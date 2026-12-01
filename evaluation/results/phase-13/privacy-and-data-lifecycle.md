# Sentinel Phase 13 — Privacy & Local Data Lifecycle Specification

Generated: 2026-11-30  
Model: **100% Local-First, Single-User Desktop Security Application**

---

## 1. Core Privacy Guarantees

1. **Zero Automatic Scanning**: Sentinel never scans files on your hard drive automatically. Analysis runs only on folders, ZIP archives, built-in samples, or GitHub URLs explicitly selected by the user.
2. **Read-Only Analysis of Scanned Projects**: Sentinel never modifies files inside your source project directory, never executes project code, and never installs project dependencies (`npm install` / `pip install`). Approval-gated remediation patches are generated and verified against isolated in-memory/temporary snapshots, never overwriting your working tree silently.
3. **Zero Telemetry or Analytics**: Sentinel sends zero usage analytics, crash reports, telemetry beacons, or tracking events to any third party.
4. **Loopback-Only Local Operation**: By default, the local server listens strictly on `http://127.0.0.1:3000` so scan results are accessible only from your own machine.

---

## 2. Exact Local Storage Paths & Retention

| Data Artifact | Local Path | Contents | Lifecycle & Cleanup |
|---|---|---|---|
| **Primary SQLite Database** | `./data/sentinel.sqlite` (+ `-wal`, `-shm`) | Workspace sessions, scan metadata, normalized findings, perspective mappings, remediation verification history, app preferences. | Retained locally across restarts. Individual scans can be deleted via UI/API; expired scan records can be pruned automatically. |
| **Verified Database Backups** | `./data/backups/sentinel-backup-*.sqlite` (+ `.meta.json`) | WAL-safe `VACUUM INTO` copies with SHA-256 integrity metadata. | Auto-pruned to latest `SENTINEL_BACKUP_RETENTION` (default `10`) standard backups. `recovery-pre-restore-*` snapshots are preserved automatically for rollback safety. |
| **Local Session Signing Key** | `./data/.local-session-secret` | Auto-generated 48-byte CSPRNG secret for local HMAC CSRF & cookie signing. | Created once on first production launch (`0600`). Delete to rotate local session keys (invalidates active browser sessions). |
| **Launcher Runtime Metadata** | `./data/sentinel-runtime.json`, `./data/logs/sentinel-server.log` | Active local PID, port, mode, and redacted server logs. | PID file removed automatically on graceful shutdown (`sentinel:stop`). |
| **Temporary Scanner Scratch Dirs** | `os.tmpdir()/sentinel-native-*` | Ephemeral copies created ONLY when optional native CLI tools (`semgrep` / `gitleaks`) are installed and enabled. | Removed immediately in `finally` after every scan; orphaned directories from hard crashes are swept automatically on startup, shutdown, or via `POST /api/storage/cleanup-temp`. |
| **In-Memory Source Snapshots** | RAM only (bounded LRU, max 20 snapshots) | Transient source snapshot used for approval-gated remediation verification and scan rerun during the current server process. | Cleared automatically on server stop/restart; never written to disk outside explicit temporary scanner scratch dirs. |

---

## 3. Explicit Disclosure of Optional Outbound Network Connections

Core local scanning (JS/TS AST, Python AST, cross-file taint, secrets/config, contextual config, offline CVE baseline, remediation planning/verification, exports) requires **zero internet access**.

When **Online** (`SENTINEL_OFFLINE_MODE=false`, default), only three explicitly scoped optional integrations may make outbound HTTPS calls:

| Optional Integration | Trigger | Data Sent Externally | Disabled in Offline Mode? |
|---|---|---|---|
| **OSV.dev Dependency Advisory Lookup** (`api.osv.dev`) | During scans of projects with resolved lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`). | Package names, ecosystems, and resolved version numbers ONLY. **Never sends source code, file paths, or secrets.** | **Yes** (`SENTINEL_OFFLINE_MODE=true` skips all OSV network calls immediately and uses the offline verified baseline). |
| **GitHub Repository Import** (`github.com` / `api.github.com`) | Only when the user explicitly submits a GitHub repository URL. | Requested public repository URL (and optional user-configured `GITHUB_TOKEN` header). | **Yes** (returns `503 Service Unavailable` with clear offline explanation). |
| **Gemini AI Finding Walkthrough** (`@google/genai`) | Only when the user explicitly configures `GEMINI_API_KEY` AND clicks "Enrich with AI" on an individual finding. | Single redacted finding summary and short redacted code snippet ONLY. **Never sends full repositories or unredacted secrets.** | **Yes** (unavailable without `GEMINI_API_KEY` or internet; deterministic built-in explanations remain 100% functional). |

---

## 4. Strict Offline Mode

Users handling proprietary or air-gapped repositories can launch Sentinel in strict offline mode:
- Windows PowerShell: `.\start-sentinel.ps1 -Offline`
- Cross-platform npm: `SENTINEL_OFFLINE_MODE=true npm run sentinel:start`

In offline mode:
- Zero outbound HTTP/HTTPS requests are initiated by Sentinel.
- `/api/diagnostics` and the **Local & Privacy** UI modal explicitly display **Strict Offline Mode Active**.
- Scan completeness statements honestly disclose that live OSV.dev queries were skipped and only the offline verified CVE baseline was evaluated.

---

## 5. Complete Local Data Erasure

To erase all locally persisted Sentinel data without affecting your scanned source projects:
1. Stop Sentinel (`npm run sentinel:stop` or `.\start-sentinel.ps1 -Stop`).
2. Delete the `./data/` directory inside the Sentinel repository folder.
3. On next launch, Sentinel initializes a clean SQLite database and fresh local session secret automatically.
