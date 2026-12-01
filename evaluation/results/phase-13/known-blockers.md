# Sentinel Phase 13 — Known Blockers, Conditional Items & Future Tuning

Generated: 2026-11-30

In accordance with Sentinel's zero-fabrication reliability policy, this document lists every verification item that could **not** be executed directly inside this Linux x64 verification environment, along with real-world pilot findings that inform future (post-Phase 13) rule tuning.

---

## 1. Environment-Bound Conditional Items (Why Verdict Is `CONDITIONAL`, Not Unconditional `READY`)

### COND-01 — Native Windows PowerShell Execution & Post-Reboot Verification
- **What could not be verified here**: Executing `.\start-sentinel.ps1` natively in Windows PowerShell 5.1 / PowerShell 7 on Windows 10/11, validating PowerShell ExecutionPolicy behavior, Windows `netstat`/`Get-NetTCPConnection` port-conflict resolution, Windows browser auto-launch (`Start-Process`), and clean startup immediately after a Windows reboot.
- **What WAS verified**: 100% of the underlying launcher logic in `scripts/sentinel-ctl.mjs` (cold production build/start, duplicate-instance detection, safe port-conflict handling without killing unrelated processes, graceful restart, graceful shutdown, strict offline startup, and SQLite backup/restore CLI commands) was executed live against the compiled `dist/server.mjs` bundle (`startup-verification.json`: all 6 checks passed).
- **Exact Windows Acceptance Command**:
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\start-sentinel.ps1
  powershell -ExecutionPolicy Bypass -File .\start-sentinel.ps1 -Status
  powershell -ExecutionPolicy Bypass -File .\start-sentinel.ps1 -Backup
  powershell -ExecutionPolicy Bypass -File .\start-sentinel.ps1 -Offline
  powershell -ExecutionPolicy Bypass -File .\start-sentinel.ps1 -Stop
  ```

### COND-02 — Real-World Pilot Against User's Personal Windows Project Folders (`C:\`)
- **What could not be verified here**: Selecting and scanning private development repositories residing on the user's personal Windows filesystem via local folder upload or ZIP upload (including Windows backslash path normalization, NTFS long paths, and CRLF line endings in live desktop folders).
- **What WAS verified**: Read-only scans across 5 real, non-benchmark multi-file applications (Sentinel frontend `src/`, Sentinel backend `server/` + `shared/` + `scripts/`, `gothinkster/flask-realworld-example-app`, `nsidnev/fastapi-realworld-example-app`, and `gothinkster/node-express-realworld-example-app` — 289 files, 32 manually triaged findings).
- **Recommended Windows Acceptance Step**: After starting Sentinel locally on Windows, run read-only folder/ZIP scans on 2–3 of your own local JS/TS and Python projects in Offline Mode and confirm clean results, accurate file counts, and zero modification to your project directories.

### COND-03 — Optional External Native CLI Scanners (`semgrep` / `gitleaks`) on Windows
- **What could not be verified here**: Neither `semgrep` nor `gitleaks` was installed in this container (`dependency-and-runtime-audit.json`), so their runtime fallback (`unavailable`) was verified, while Windows-specific binary execution of `semgrep.exe` / `gitleaks.exe` could not be benchmarked.
- **Impact**: **Non-blocking**. Both tools are strictly optional; Sentinel's built-in JS/TS AST, Python AST, taint, config/secret, and dependency engines operate with zero reliance on external CLIs.

---

## 2. Non-Blocking Observations from the Real-World Pilot (Deferred to Future Rule-Tuning Phase)

Per Phase 13 scope rules, working detection rules were **not** rewritten during this reliability phase. The real-world pilot honestly surfaced five concrete precision/coverage opportunities to address in a future detection-tuning pass:

1. **SAST Self-Scan String/Comment Matching (`pilot-02`, 10 false positives)**: `CFG-TLS-DISABLED`, `SEC-DB-CONN`, and `BE-EXCESSIVE-USER-DATA` fired on rule description strings, comments, and remediation code examples inside Sentinel's own security-engine source files. Restricting SQL/TLS matchers away from comments and non-executable string literals will eliminate this noise.
2. **Public Social Endpoints Flagged as IDOR/BOLA (`pilot-03`, 4 FPs; `pilot-05`, 1 FP)**: `PY-IDOR-BOLA` reported `Confirmed` on intentionally public Conduit routes (`GET /api/articles/<slug>`, `POST/DELETE /api/articles/<slug>/favorite`, `POST /api/articles/<slug>/comments`). Downgrading `GET` and social sub-resource routes to `Needs Review` unless private-tenant markers are present will substantially reduce false positives on public content APIs.
3. **Custom Express CSRF Middleware Recognition (`pilot-02`, 1 FP)**: `BE-CSRF-MISSING` failed to recognize Sentinel's custom `createCsrfProtectionMiddleware` mounted via `app.use('/api', ...)`.
4. **CI / Dev-Only Database URLs Severity (`pilot-04`, 3 `Needs Review` items)**: Hardcoded `localhost` Postgres credentials in `.github/workflows/*.yml` and `docker-compose.yml` were graded `Critical` identically to production credentials; applying contextual environment downgrading would improve triage priority.
5. **Missing Lockfile in Sentinel Repository (`pilot-01` / `pilot-02`, Confirmed TP)**: Sentinel's own workspace currently has no committed `package-lock.json`. Running `npm install --package-lock-only` when preparing a release archive will enable reproducible installs and full transitive CVE scanning on Sentinel itself.

---

## 3. Summary of Hard Blockers

- **Critical / P0 Hard Blockers in Codebase**: **0**
- **Test Failures**: **0** (`120/120` automated tests passing across Phases 1–13)
- **Database Integrity / Backup / Crash Recovery Failures**: **0** (`9/9` backup/restore drills + `3/3` recovery drills passed)
- **Windows Host Acceptance Pending**: `COND-01` and `COND-02` above.
