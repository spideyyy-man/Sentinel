# Sentinel Local Operations, Backup & Safe Update Guide

Sentinel is a **local, single-user desktop security analyzer**. It runs entirely on your machine (`127.0.0.1`), stores scan history in a local SQLite WAL database, and never requires cloud services, Docker, or remote databases.

---

## 1. Prerequisites

| Dependency | Requirement | Purpose |
|---|---|---|
| **Node.js** | **22.5+ (Mandatory)** | Runs the local Express backend, Vite frontend build, Babel JS/TS AST engine, and built-in `node:sqlite` database (zero native C++ build tools required). |
| **Python 3** | **3.8 – 3.13 (Required for Python scans)** | Runs `pyAstBridge.py` in isolated `-I` mode to parse `.py` ASTs without executing scanned code. If absent, JS/TS and config scanning still work and Python status is reported honestly as `unavailable`. |
| **Semgrep / Gitleaks** | **Optional** | Supplemental external CLI scanners when installed on `PATH`. Sentinel's built-in AST, taint, config, and secret engines run without them. |

---

## 2. One-Command Local Startup & Lifecycle

### Windows (PowerShell)
```powershell
# Start local production server (auto-builds dist/ if needed, opens browser)
.\start-sentinel.ps1

# Start in strict offline mode (zero outbound network requests)
.\start-sentinel.ps1 -Offline

# Start in development mode or on a custom port
.\start-sentinel.ps1 -Mode dev -Port 3001

# Check health & diagnostics
.\start-sentinel.ps1 -Status

# Graceful shutdown
.\start-sentinel.ps1 -Stop
```

### Cross-Platform npm / Node CLI (Windows, Linux, macOS)
```bash
npm run sentinel:start      # Local production server on http://127.0.0.1:3000
npm run sentinel:dev        # Local development server
npm run sentinel:status     # Live health & diagnostics summary
npm run sentinel:restart    # Graceful restart
npm run sentinel:stop       # Graceful shutdown
```

### Operational Guarantees
- **Loopback-only by default**: Binds strictly to `127.0.0.1` unless `--host` or `HOST` is explicitly specified.
- **Duplicate-instance protection**: Re-running startup detects the healthy local Sentinel instance and avoids spawning duplicate backends against the same database.
- **Safe port-conflict handling**: If another application occupies port `3000`, Sentinel reports the conflicting process and prints recovery instructions (`--port 3001`). It **never** kills unrelated processes.
- **Auto-generated local session secret**: On first local start, Sentinel generates a 48-byte CSPRNG secret at `data/.local-session-secret` (`0600`) to sign local workspace cookies and CSRF tokens without manual setup.

---

## 3. Offline Operation

Set `SENTINEL_OFFLINE_MODE=true` or pass `--offline` / `-Offline`:
- **Works 100% offline**: Local folder scanning, ZIP upload scanning, built-in sample library, JS/TS AST & cross-file taint, Python AST & cross-file taint, config/secret analysis, finding triage, remediation planning, verification, JSON/HTML exports, and SQLite backup/restore.
- **Disabled cleanly offline**:
  - Live `api.osv.dev` dependency queries are bypassed immediately (Sentinel marks Layer 4 as `partial` and applies only its minimal offline verified baseline).
  - Public GitHub repository import returns HTTP `503` with clear guidance to use Local Folder or ZIP upload.
  - Optional Gemini AI walkthroughs are not called.

---

## 4. Verified Local Backup & Restore

Sentinel stores scan history, findings, coverage reports, remediation verification history, and preferences in `data/sentinel.sqlite` (SQLite WAL mode).

### Creating a Verified Backup
```bash
npm run sentinel:backup
# or on Windows PowerShell:
.\start-sentinel.ps1 -Backup
```
Backups use SQLite `VACUUM INTO` (WAL-safe, consistent snapshot), run `PRAGMA integrity_check` and `PRAGMA foreign_key_check`, write a `.meta.json` sidecar with SHA-256 checksum, app version, schema version, and row counts, and automatically prune old non-recovery backups beyond the retention limit (default: 10).

### Restoring a Backup
```bash
# 1. Stop Sentinel first (or restore via Local Status & Privacy modal when no scans are active)
npm run sentinel:stop

# 2. List available verified backups
npm run sentinel:backups

# 3. Restore a specific verified backup
npm run sentinel:restore -- sentinel-backup-YYYY-MM-DDTHH-MM-SS-SSSZ.sqlite
```
Before replacing the live database, Sentinel:
1. Verifies the backup file's SQLite magic header, SHA-256 checksum, `PRAGMA integrity_check`, `PRAGMA foreign_key_check`, and schema version compatibility.
2. Creates a verified pre-restore recovery backup of the current database.
3. Replaces the database atomically, cleans stale `-wal`/`-shm` sidecars, and re-verifies integrity — rolling back automatically if any step fails.

---

## 5. Safe Manual Update & Rollback Procedure

Sentinel **never** performs silent background updates or silent detection-rule changes.

### Updating Sentinel Locally
1. **Create a pre-update backup**:
   ```bash
   npm run sentinel:backup
   ```
2. **Stop the running local server**:
   ```bash
   npm run sentinel:stop
   ```
3. **Pull or unpack the new release** and install any updated dependencies:
   ```bash
   git pull --ff-only
   npm install
   ```
4. **Rebuild the local production bundle**:
   ```bash
   npm run build
   ```
5. **Start Sentinel and verify health & migrations**:
   ```bash
   npm run sentinel:start
   npm run sentinel:status
   ```
   Verify `Integrity=OK`, `WAL=ON`, and expected `schemaVersion` in the diagnostics output.

### Rolling Back an Update
1. Stop Sentinel (`npm run sentinel:stop`).
2. Check out the previous git tag/commit and rebuild (`npm install && npm run build`).
3. Restore the pre-update verified backup (`npm run sentinel:restore -- <pre-update-backup.sqlite>`).
4. Restart Sentinel (`npm run sentinel:start`) and confirm `/api/diagnostics` reports `integrityOk: true`.
