# Sentinel Phase 13 — Local Security Hardening Report

Generated: 2026-11-30  
Scope: Host, network, browser-to-backend, ingestion, subprocess, storage, and logging security controls for single-user local desktop operation.

---

## 1. Local Network & Origin Protection

| Control | Implementation | Verification Status |
|---|---|---|
| **Loopback-Only Bind Default** | `resolveListenConfig()` in `server.ts` defaults `host` strictly to `127.0.0.1` (never `0.0.0.0` unless explicitly overridden by user env var). Prevents accidental exposure of Sentinel's API or scan results on local Wi-Fi/LAN networks. | **Verified** (`phase13LocalReadiness.test.ts` + live `startup-verification.json`) |
| **DNS-Rebinding / Host-Header Guard** | `localHostHeaderGuard` (`server/security/workspaceAuth.ts`), mounted on `/api`, validates the HTTP `Host` header against `localhost`, `127.0.0.1`, `[::1]`, configured preview hosts (`APP_URL` / `SHARED_APP_URL`), and optional `SENTINEL_ALLOWED_HOSTS`. Rejects spoofed `Host: evil.example.com` requests with `403 Forbidden`. | **Verified** (`phase13LocalReadiness.test.ts`) |
| **Same-Origin CORS & Fetch Metadata** | `sameOriginGuard` restricts browser cross-origin access to exact allowed local origins and blocks `Sec-Fetch-Site: cross-site` mutations. | **Verified** (Phase 5 + Phase 13 test suites) |
| **CSRF Protection on State-Changing Routes** | `createCsrfProtectionMiddleware` enforces `HttpOnly; SameSite=Strict` workspace session cookie + HMAC-derived `X-Sentinel-CSRF` token on all `POST`/`PUT`/`PATCH`/`DELETE` `/api/*` routes, including new `/api/storage/backup`, `/api/storage/restore`, `/api/storage/cleanup-temp`, and `/api/scan/:scanId/rerun`. | **Verified** (`phase13LocalReadiness.test.ts`) |
| **Workspace Session Secret Provisioning** | `scripts/sentinel-ctl.mjs` auto-generates a 48-byte CSPRNG session secret stored locally in `data/.local-session-secret` (`0600` permissions) when launching production mode, avoiding weak or hardcoded fallback secrets. | **Verified** (`startup-verification.json`) |

---

## 2. File Ingestion, Archive & Subprocess Safety

| Threat Vector | Control | Verification Status |
|---|---|---|
| **Scanned Code Execution** | Sentinel is strictly static-only. It never executes uploaded JS/TS/Python code, never invokes `npm install`/`pip install`, and never runs build scripts from scanned targets. | **Verified** (Read-only pilot manifest + architectural audit) |
| **ZIP Path Traversal (`Zip Slip`) & Symlink Escape** | `server/ingestion/safeIngest.ts` normalizes POSIX paths, rejects `..`, absolute paths, Windows drive letters, NUL bytes, and symlink entries (`unixPermissions` mode check). | **Verified** (Phase 4 & Phase 5 tests) |
| **ZIP Bomb / Unbounded Upload** | Enforces upload size limit, max extracted bytes, max file count, max per-file size, and compression-ratio bounds in `safeIngest.ts` and `multer` limits. | **Verified** (Phase 4 & Phase 5 tests) |
| **Command Injection in Subprocesses** | Python AST bridge (`pythonAstParser.ts`) and optional native CLI adapters (`nativeScanners.ts`) exclusively invoke `execFile` / `spawn` with argument arrays (`shell: false`) and `windowsHide: true`. Python runs in isolated mode (`-I`) so malicious `PYTHONPATH` or local modules in a scanned project cannot hijack the AST bridge. | **Verified** (Code audit + `phase13LocalReadiness.test.ts`) |
| **Python Bridge Memory & Timeout Ceilings** | `pythonAstParser.ts` enforces batch limits (100 files / 6 MB), 30s subprocess timeout, and a hard **32 MB stdout ceiling** (`MAX_BRIDGE_STDOUT_BYTES`) that terminates runaway bridges via `SIGKILL`. | **Verified** (Code audit + unit/recovery tests) |
| **Backup/Restore Path Traversal** | `resolveSafeBackupPath()` enforces strict basename allowlist (`^[A-Za-z0-9._-]+\.sqlite$`) and resolved `baseDir + path.sep` containment. | **Verified** (`DRILL-06` + `POST /api/storage/restore` API test) |
| **GitHub Import SSRF** | `ingestGitHubRepository()` restricts URLs strictly to HTTPS `github.com` owner/repo archive endpoints with size/timeout caps; blocked with `503` when `SENTINEL_OFFLINE_MODE=true`. | **Verified** (`startup-verification.json` + `phase13LocalReadiness.test.ts`) |

---

## 3. Secret Redaction & Information Disclosure Controls

- **Structured Log Redaction (`server/observability/logger.ts`)**: Redacts sensitive object keys (`authorization`, `cookie`, `token`, `secret`, `password`, `apiKey`, `credential`, `privateKey`, etc.) and inline patterns including:
  - AWS access keys (`AKIA...`), Stripe keys (`sk_live_...`), GitHub PATs (`ghp_...`, `github_pat_...`)
  - Google / Gemini API keys (`AIza...`), Slack tokens (`xox[baprs]-...`)
  - PEM private key headers (`-----BEGIN ... PRIVATE KEY-----`)
  - Database URLs with embedded credentials (`postgres://`, `mysql://`, `mongodb://`, `redis://`)
  - Bearer tokens, `sentinel_ws` session cookies, and `SENTINEL_LOCAL_SECRET` / `SENTINEL_SESSION_SECRET` values.
- **Finding Evidence Masking**: Detected credentials in scanned files are masked before persistence and export (`evidenceHelper.ts`).
- **Safe Diagnostics (`GET /api/diagnostics`)**: Exposes runtime health, storage integrity, engine availability, and privacy guarantees while never returning secrets, session tokens, API keys, or environment variable values.
- **Safe Port-Conflict Handling**: `scripts/sentinel-ctl.mjs` detects port conflicts and identifies the owning process without ever terminating an unrelated user process (`startup-verification.json`: `unrelatedProcessUntouched: true`).

---

## 4. Residual Hardening Notes (Non-Blocking for Local Single-User Use)

1. **Windows File ACLs on `data/.local-session-secret`**: POSIX `chmod 0600` is applied automatically; on NTFS Windows hosts, the file inherits the user's local directory ACL (typically owner-private when cloned under `%USERPROFILE%`). Users should avoid installing Sentinel in world-writable shared directories such as `C:\Temp` or `C:\Users\Public`.
2. **Inline `multer` `fileFilter`**: Observed during self-scan (`pilot-02`), `zipUpload` and `folderUpload` enforce size/count limits in `multer` and perform extension/magic-byte validation in `safeIngest.ts`. Adding an inline `fileFilter` in a future maintenance pass would reject disallowed MIME/extensions even earlier in the multipart stream.
