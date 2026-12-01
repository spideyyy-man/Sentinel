# Sentinel Phase 13.5 — Native Windows Acceptance & Final Release Report

Date: 2026-11-30  
Observed Host: **Linux x64 (`Linux 4.19.0-gvisor x86_64`, `Node v22.23.5`, `Python 3.11.2`)**

---

## 1. Final Release Verdict: **CONDITIONAL RELEASE**

This AI Studio workspace runs inside a **Linux x64 container**, not on your local Windows machine. Windows PowerShell (`powershell.exe` / `pwsh`), Windows networking cmdlets (`Get-NetTCPConnection`), Windows process inspection (`Win32_Process`), your local `C:\` project directories, and a real Windows reboot cycle are **physically unavailable** from this environment.

In strict compliance with Phase 13.5's zero-fabrication rules:
- **Zero** Windows-only gates have been marked `PASSED`.
- **Zero** fake PowerShell logs, fake `C:\` paths, or simulated reboot results have been generated.
- The release verdict therefore remains **`CONDITIONAL RELEASE`** until the acceptance suite is executed directly on your Windows host.

---

## 2. Genuine Windows Deployment Fixes Completed During Phase 13.5 Audit

Inspecting `start-sentinel.ps1`, `scripts/sentinel-ctl.mjs`, `server.ts`, `server/storage/sqliteBackupManager.ts`, and `server/engine/python/pythonAstParser.ts` specifically for Windows runtime behavior uncovered **four real Windows-only defects** that would have caused failures on your Windows host. All four were fixed and regression-tested:

1. **Fixed Node.js 22 Windows `.cmd` `EINVAL` Crash (`scripts/sentinel-ctl.mjs`)**: Removed `npm.cmd` and `tsx.cmd` spawns (which fail with `EINVAL` without `shell: true` on Node 22 Windows due to CVE-2024-27980) and replaced them with direct `process.execPath` (`node.exe`) execution of `tsx/dist/cli.mjs` and `npm-cli.js` / `vite.js`.
2. **Fixed Windows Graceful Shutdown (`server.ts` + `scripts/sentinel-ctl.mjs`)**: Added loopback-only, no-`Origin`, constant-time HMAC-SHA256 authenticated `POST /api/local/shutdown` so `.\start-sentinel.ps1 -Stop` cleanly drains HTTP connections, aborts active scans, cleans temp dirs, and closes SQLite WAL on Windows instead of hard-terminating via Win32 `TerminateProcess()`.
3. **Hardened Windows NTFS SQLite Restore (`server/storage/sqliteBackupManager.ts`)**: Added bounded retry (6 attempts with backoff on `EBUSY`/`EPERM`/`EACCES`) around WAL/SHM removal and staged rename to tolerate transient NTFS / Windows Defender file-handle release delays.
4. **Hardened Windows Python Worker Cancellation (`server/engine/python/pythonAstParser.ts`)**: Added `taskkill /PID <pid> /T /F` child-process-tree termination on `win32` so cancelling a Python scan launched via `py -3` cleanly terminates both `py.exe` and its child `python.exe`.

---

## 3. Turnkey Native Windows Acceptance Harness Delivered

To let you complete all 10 Windows acceptance gates directly on your Windows machine in two commands without manual boilerplate, this phase added:
- `scripts/windows-phase13-5-acceptance.ps1` (native Windows PowerShell runner — safe single-process `-ExecutionPolicy Bypass`, never modifies global execution policy, never forcibly reboots, never auto-scans `C:\`).
- `scripts/windows-phase13-5-helper.mjs` (loopback Host-header/CORS/CSRF probes, explicit read-only directory pilot with before/after SHA-256 immutability proof across `auto`/`javascript_typescript`/`python` modes, and isolated Windows backup/restore + cancellation drills).

### Exact Windows Execution Steps
1. On your Windows PC inside the Sentinel repository directory:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\windows-phase13-5-acceptance.ps1 `
     -ProjectDirs "C:\path\to\js-project-1","C:\path\to\js-project-2","C:\path\to\py-project-1","C:\path\to\py-project-2"
   ```
2. Manually reboot Windows, then run:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\windows-phase13-5-acceptance.ps1 -PostReboot
   ```
3. Review the generated `evaluation/results/phase-13-5/*.json` artifacts (and manually triage findings in `windows-finding-triage.json`) to promote the verdict from **`CONDITIONAL RELEASE`** to **`RELEASE READY`**.

---

## 4. Artifact Inventory (`evaluation/results/phase-13-5/`)

All 12 required deliverable paths are present and honestly populated with current non-Windows status (ready to be overwritten with real Windows-host telemetry when `scripts\windows-phase13-5-acceptance.ps1` runs on Windows):

- `phase-13-5-report.md`
- `windows-environment-audit.json`
- `windows-startup-verification.json`
- `windows-network-security.json`
- `windows-reboot-verification.json`
- `windows-real-project-pilot.json`
- `windows-finding-triage.json`
- `windows-backup-restore.json`
- `windows-process-cleanup.json`
- `windows-regression-results.json`
- `final-release-readiness-checklist.md`
- `remaining-blockers.md`
