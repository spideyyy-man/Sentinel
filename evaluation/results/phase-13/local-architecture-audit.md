# Sentinel Phase 13 — Stage A: Complete Local Architecture Audit

Audit Date: 2026-11-30
Repository: `sentinel-security-intelligence` (`v1.0.0`)
Target Deployment Architecture: **Local, single-user Windows desktop application** (local browser UI + local Express backend + local SQLite WAL database + local JS/TS & Python static analysis engines; zero mandatory cloud services).

---

## 1. Current Application Architecture Findings

| Subsystem | Current Implementation | Audit Status | Identified Gaps for Local Production Readiness |
|---|---|---|---|
| **Frontend Startup** | Vite 8 (`vite.config.ts`) mounted as middleware in dev (`server.ts:1226`); compiled static bundle (`dist/`) served by Express in production (`server.ts:1241`). | Working | No unified Windows launcher; `npm start` uses Unix-only `NODE_ENV=production node dist/server.mjs` syntax which fails in Windows PowerShell/CMD. |
| **Backend Startup & Networking** | Express 4 in `server.ts`, bundled to `dist/server.mjs` via `esbuild`. | **Needs Hardening** | `resolveListenConfig()` defaults `host` to `0.0.0.0` (`server.ts:1295`) instead of `127.0.0.1` (accidental LAN exposure risk on desktop). No PID lockfile or port-conflict identification. |
| **Production Runtime Config** | `server/config/runtimeConfig.ts` enforces PostgreSQL by default in `NODE_ENV=production` and requires explicit `SENTINEL_ALLOW_SINGLE_INSTANCE_SQLITE=true` + 32-char `SENTINEL_SESSION_SECRET`. | **Needs Local Ergonomics** | Cloud-oriented defaults block zero-config local Windows production startup unless launcher auto-provisions a local cryptographic session secret and sets `SENTINEL_STORAGE_PROVIDER=sqlite` + `SENTINEL_ALLOW_SINGLE_INSTANCE_SQLITE=true`. |
| **API Routing & Security** | Cookie + in-memory workspace session (`workspaceAuth.ts`), HMAC CSRF token (`X-Sentinel-CSRF`), same-origin CORS guard, sliding-window rate limiter, ownership checks on `/api/scan/:scanId/*`. | Strong | `getAllowedOrigins()` trusts incoming `Host` / `X-Forwarded-Host` without strict local Host-header validation. No `/api/diagnostics` endpoint for startup health/engine/storage summary. |
| **Local Database (`SQLite`)** | `SqliteScanRepository` (`server/storage/scanRepository.ts`) uses Node.js built-in `node:sqlite` (`DatabaseSync`) with `PRAGMA journal_mode = WAL`, `foreign_keys = ON`, `busy_timeout = 5000`, transactional `saveScanResult`. | **Needs Hardening** | No `schema_migrations` table (`migrationVersion` hardcoded `'001'`); no `remediation_history` or `app_preferences` persistence; basic `backupSqliteDatabase` exists but lacks metadata sidecars, SHA-256 verification, integrity validation (`PRAGMA integrity_check` / `foreign_key_check`), retention pruning, and atomic verified restore with pre-restore recovery backup. |
| **Scan Lifecycle & Crash Recovery** | `ScanSessionManager` (`server/engine/scanOrchestrator.ts`) persists scans before execution, supports `POST /api/scan/:scanId/cancel` with `AbortController`, and runs `markInFlightScansInterrupted()` on startup. | **Needs Hardening** | Missing explicit `queued`, `initializing`, and `cancelling` persisted states (`markInFlightScansInterrupted` only checks `status = 'running'`). `AbortSignal` is NOT forwarded to `pythonAdapter.analyze`, `runLayer4Dependencies`, or `runOptionalNativeScanners`. No `POST /api/scan/:scanId/rerun` endpoint. |
| **Python AST Bridge** | `server/engine/python/pythonAstParser.ts` spawns `python3`/`py -3`/`python` with `-I` (isolated mode) running `pyAstBridge.py` over stdin/stdout JSON in bounded batches (100 files / 6 MB / 30s timeout). | **Needs Hardening** | `resolveBridgeScriptPath()` does not check `../server/engine/python/pyAstBridge.py` relative to `dist/server.mjs` when started outside repo root. `stdoutChunks` lacks a hard memory ceiling. `AbortSignal` was wired in `parsePythonFiles()` but omitted in `scanOrchestrator.ts`. |
| **External Tool Adapters** | `server/engine/nativeScanners.ts` probes `semgrep` / `gitleaks` on `PATH` using `execFile` (no shell), runs in isolated `os.tmpdir()/sentinel-native-*` dir, cleans up in `finally`. | **Needs Hardening** | Does not accept `AbortSignal` to kill running CLI tools on cancel; does not clean up orphaned `sentinel-native-*` temp directories left behind after a hard crash/power loss. |
| **Offline Operation & Caches** | Layer 4 (`layer4Dependencies.ts`) queries `api.osv.dev` with retry + offline baseline fallback; Python OSV lookup defaults to offline. | **Needs Hardening** | No explicit `SENTINEL_OFFLINE_MODE=true` fast-path (offline scans wait on DNS/HTTPS timeouts before falling back). `vulnDetailCache` Map in `layer4Dependencies.ts` is unbounded. |
| **WebGL Resource Lifecycle** | `ThreeCanvas.tsx` suspends rendering on non-3D screens (`FindingRegistryScreen`, `FindingDetailScreen`) and disposes geometries/materials/renderer on unmount. | Good | Preserve existing suspension & cleanup; verify zero WebGL errors in live browser check. |
| **Secret Redaction & Logging** | `server/observability/logger.ts` redacts sensitive keys and inline token patterns (`AKIA`, `sk_live_`, `ghp_`, `Bearer`, `postgres://`, `sentinel_ws`). | Good | Add additional redaction patterns for `AIza...` (Google/Gemini keys), `xox[baprs]-` (Slack), private key PEM headers, and `SENTINEL_LOCAL_SECRET` / arbitrary `*_SECRET` env values. |

---

## 2. Operational Behaviour Matrix (Baseline Pre-Phase 13)

| Scenario | Pre-Phase 13 Behaviour | Target Phase 13 Behaviour |
|---|---|---|
| Fresh terminal startup on Windows | Requires manually running `npm run dev` or setting Unix env vars | Single command `.\start-sentinel.ps1` (or `npm run sentinel:start`) verifies runtimes, builds if prod, starts on `127.0.0.1:3000`, polls `/api/health` + `/api/diagnostics`, prints diagnostics summary, opens browser |
| Multiple startup attempts | Second instance crashes with `EADDRINUSE` | Detects existing healthy Sentinel PID/instance and reports its URL instead of spawning duplicates |
| Port conflict (non-Sentinel app on 3000) | Crashes with generic `server_listen_error` | Identifies owning process (PID + name), NEVER kills unrelated processes, prints safe recovery instructions (`-Port 3001`) |
| Missing Python runtime | JS/TS scans work; Python files report `unavailable` | Preserved and surfaced explicitly in startup diagnostics + `/api/diagnostics` |
| Offline operation | Local scans work after OSV network timeout delay | Explicit `SENTINEL_OFFLINE_MODE=true` fast-path skips outbound OSV/GitHub immediately with clear partial-coverage disclosure |
| Backend crash mid-scan | Active `running` scans marked `interrupted` on restart | All non-terminal states (`queued`, `initializing`, `running`, `cancelling`) recovered to `interrupted` cleanly; orphaned temp dirs purged; clean rerun available without duplicate records |
| User cancellation | Aborts JS pipeline stages; Python/OSV/native child processes could linger | `AbortSignal` propagates end-to-end into Python AST subprocess, OSV fetch, and native CLI subprocesses; active workers terminated immediately and verified |
| Database backup & restore | Basic `VACUUM INTO` helper only; no CLI/API/restore/verification | Full WAL-safe backup + SHA-256 + `integrity_check` + retention policy + verified restore with mandatory pre-restore recovery backup and automatic rollback on verification failure |
