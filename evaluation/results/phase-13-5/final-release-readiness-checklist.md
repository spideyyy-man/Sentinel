# Sentinel Phase 13.5 — Final Release Readiness Checklist

Generated: 2026-11-30  
Observed Verification Host: **Linux x64 (`Linux 4.19.0-gvisor x86_64`) — NOT Windows**  
Final Verdict: **CONDITIONAL RELEASE**

> Zero-Fabrication Rule: No Windows gate is marked `PASSED` without actual native Windows execution evidence.

| # | Release Gate | Required Evidence | Current Status | Notes |
|---|---|---|---|---|
| 1 | **Windows environment** | Native Windows runtime audit (`Win32_OperatingSystem`, PowerShell, Node, Python) | **BLOCKED (Non-Windows Host)** | This container is Linux x64 (`pwsh`/`powershell` absent). Run `scripts\windows-phase13-5-acceptance.ps1` on Windows. |
| 2 | **Native PowerShell launcher** | Real `.\start-sentinel.ps1` execution on Windows | **BLOCKED (Non-Windows Host)** | Static Windows audit caught & fixed `.cmd` `EINVAL` (Node 22) and Windows graceful shutdown (`POST /api/local/shutdown`); live `.ps1` execution pending Windows host. |
| 3 | **Post-reboot operation** | Real Windows OS reboot (`LastBootUpTime` delta) | **PENDING** | Never inferred from process restart. Run Stage 1, reboot Windows manually, then run `-PostReboot`. |
| 4 | **Local network security** | Live Windows socket inspection (`Get-NetTCPConnection`) + HTTP probes | **BLOCKED (Non-Windows Host)** | Loopback bind, Host-header DNS-rebinding guard, CSRF, and `/api/local/shutdown` HMAC verified in unit tests; live Windows socket inspection pending Windows host. |
| 5 | **Real Windows projects** | Explicitly approved read-only pilot on `C:\` directories | **BLOCKED (Non-Windows Host)** | `C:\` filesystem inaccessible from Linux container. Supply 4–5 approved directories via `-ProjectDirs` on Windows. |
| 6 | **Source immutability** | Before/after SHA-256 tree hash on Windows directories | **BLOCKED (Non-Windows Host)** | Built into `scripts/windows-phase13-5-helper.mjs`; pending execution against approved Windows directories. |
| 7 | **Backup and restore** | Isolated Windows NTFS SQLite backup/restore drill | **BLOCKED (Non-Windows Host)** | Added Windows NTFS `EBUSY`/`EPERM` restore retry; 9/9 drills pass on Linux, NTFS execution pending Windows host. |
| 8 | **Scan cancellation** | Windows child-process tree cleanup (`py.exe` -> `python.exe`) | **BLOCKED (Non-Windows Host)** | Added `taskkill /PID /T /F` child-tree cleanup on `win32`; 3/3 drills pass on Linux, Windows process verification pending Windows host. |
| 9 | **Regression** | Existing suites + TypeScript + build pass on Windows | **PARTIAL (Linux 120/120 PASS; Windows Pending)** | 120/120 automated tests, `tsc --noEmit`, and `npm run build` pass cleanly on Linux; pending native Windows re-run. |
| 10 | **Browser** | Live local browser verification on Windows | **PARTIAL (Linux Headless PASS; Windows Pending)** | Live headless Chromium verified 0 console/page errors, `Local & Privacy` modal, backup creation, and scan-to-Findings flow; native Windows browser check pending Windows host. |
