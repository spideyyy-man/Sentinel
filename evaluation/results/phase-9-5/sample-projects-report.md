# Sentinel Phase 9.5 — Built-In Sample Project Library Report

Generated: 2026-11-27T10:33:38.654Z

## Overview

Sentinel now ships four lightweight, read-only sample projects stored under `sample-projects/` and exposed through an allowlisted server-side registry (`GET /api/samples`, `GET /api/samples/:sampleId`, `POST /api/scan/sample`). Clicking **Scan this sample** bypasses browser folder upload and executes the real production `runScanPipeline`.

## Validation Summary

| Sample ID | Name | Language | Framework | Type | Files | Size | Unique Findings | Cross-File Flows | Status |
|---|---|---|---|---|---:|---:|---:|---:|---|
| `js-vulnerable-express-api` | Express API | JavaScript / TypeScript | Express | vulnerable | 7 | 3.7 KB | 5 | 2 | PASS |
| `js-secure-express-api` | Express Secure API | JavaScript / TypeScript | Express | secure | 8 | 5.1 KB | 0 | 2 | PASS |
| `py-vulnerable-flask-api` | Flask API | Python | Flask | vulnerable | 7 | 2.8 KB | 4 | 2 | PASS |
| `py-secure-flask-api` | Flask Secure API | Python | Flask | secure | 7 | 3.9 KB | 0 | 2 | PASS |

## Detailed Per-Sample Findings

### Express API (`js-vulnerable-express-api`)
- **Ecosystem**: JavaScript / TypeScript / Express (vulnerable)
- **Active Adapters**: js-ts-adapter (Skipped: python-adapter)
- **Validation**: PASS — Detected SQL Injection, Command Injection, and BOLA/IDOR with genuine cross-file taint flow.
- **Findings**:
  - `SNT-0001` [Critical / Strong Evidence] **OS Command Injection: Untrusted Input Flows into `exec()`** (OS Command Injection) at `src/services/exportService.js:5` *(cross-file)*
  - `SNT-0002` [Critical / Strong Evidence] **SQL Injection: Untrusted Input Flows into Database .query()** (SQL Injection) at `src/services/orderService.js:9` *(cross-file)*
  - `SNT-0003` [High / Strong Evidence] **Cross-File Missing Object-Level Authorization (BOLA / IDOR) on "/invoices/:invoiceId"** (Broken Object Level Authorization (BOLA / IDOR)) at `src/controllers/invoiceController.js:8` *(cross-file)*
  - `SNT-0004` [Medium / Needs Review] **Missing Express Security Header Middleware (Helmet / CSP / Frame Protection)** (Security Header Misconfiguration) at `src/app.js:4`
  - `SNT-0005` [Low / Confirmed] **No Dependency Lockfile Found (package-lock.json / yarn.lock / pnpm-lock.yaml)** (Dependency Integrity) at `package.json:1`

### Express Secure API (`js-secure-express-api`)
- **Ecosystem**: JavaScript / TypeScript / Express (secure)
- **Active Adapters**: js-ts-adapter (Skipped: python-adapter)
- **Validation**: PASS — Clean negative control: 0 Critical/High findings (0 total).
- **Findings**: None detected (clean negative control).

### Flask API (`py-vulnerable-flask-api`)
- **Ecosystem**: Python / Flask (vulnerable)
- **Active Adapters**: python-adapter (Skipped: js-ts-adapter)
- **Validation**: PASS — Detected cross-file SQL Injection, cross-file Command Injection, BOLA/IDOR, and Flask debug=True.
- **Findings**:
  - `SNT-0001` [Critical / Confirmed] **SQL Injection via dynamic query in cursor.execute()** (SQL Injection) at `db/order_queries.py:8` *(cross-file)*
  - `SNT-0002` [Critical / Confirmed] **OS Command Injection via subprocess.run()** (Command Injection) at `services/diagnostics_service.py:5` *(cross-file)*
  - `SNT-0003` [High / Strong Evidence] **Flask Application Started with debug=True (Interactive Werkzeug Debugger)** (Security Misconfiguration) at `app.py:16`
  - `SNT-0004` [High / Strong Evidence] **Broken Object-Level Authorization (IDOR) in Flask route /api/invoices/<int:invoice_id>** (Broken Object Level Authorization (IDOR / BOLA)) at `routes/orders.py:19`

### Flask Secure API (`py-secure-flask-api`)
- **Ecosystem**: Python / Flask (secure)
- **Active Adapters**: python-adapter (Skipped: js-ts-adapter)
- **Validation**: PASS — Clean negative control: 0 findings across all Python AST, taint, and authorization checks.
- **Findings**: None detected (clean negative control).

## Security Safeguards Verified

- Strict allowlisted sample ID lookup (unknown IDs return HTTP 404).
- Path traversal, absolute path, null-byte, and symlink escape rejection (`lstatSync` + `realpathSync` confinement).
- Read-only integrity verified via SHA-256 directory snapshots before and after preview + scan.
- Existing CSRF, rate-limit, concurrency, and workspace-session isolation protections enforced on `POST /api/scan/sample`.
- Sample projects are never executed and no dependencies are installed.
