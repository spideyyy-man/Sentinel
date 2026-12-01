# Sentinel Phase 13 — Database Integrity, Recovery & Backup Report

Generated: 2026-11-30  
Storage Engine: **Local SQLite (`node:sqlite` built-in `DatabaseSync`, WAL mode)**  
Default Location: `./data/sentinel.sqlite` (configurable via `SENTINEL_DB_PATH`)  
Default Backup Directory: `./data/backups/` (configurable via `SENTINEL_BACKUP_DIR`)

---

## 1. Local SQLite Architecture & Pragmas

Sentinel persists all local operational data in a single local SQLite database file with zero external database server dependencies:

- `PRAGMA journal_mode = WAL;` — Write-Ahead Logging for crash resilience and non-blocking concurrent reads during active scans.
- `PRAGMA synchronous = NORMAL;` — Balanced durability and desktop write performance under WAL mode.
- `PRAGMA foreign_keys = ON;` — Enforces referential integrity across `workspace_sessions`, `scans`, `scan_findings`, `scan_finding_perspectives`, and `remediation_history`.
- `PRAGMA busy_timeout = 5000;` — Prevents spurious `SQLITE_BUSY` failures under concurrent API polling and scan stage updates.

---

## 2. Versioned Schema & Safe Migrations (`001` → `002`)

Phase 13 introduced an explicit `schema_migrations` table (`version`, `description`, `applied_at`) managed idempotently on repository initialization:

| Migration | Tables / Columns | Purpose |
|---|---|---|
| `001` | `workspace_sessions`, `scans`, `scan_findings`, `scan_finding_perspectives`, `rate_limit_buckets` | Core local workspace sessions, scan runs, normalized findings, multi-perspective mappings, and sliding-window rate limits. |
| `002` | `remediation_history`, `app_preferences` | Durable persistence of approval-gated remediation verification outcomes (linked via `ON DELETE CASCADE` to `scans` and `scan_findings`) and local application preferences. |

**Backward-Compatibility Verification (`DRILL-09`)**:
- Constructed a legacy `v001` database containing pre-Phase-13 tables only.
- Opened it via `SqliteScanRepository`.
- Verified automatic, non-destructive upgrade to `migrationVersion = '002'`, `PRAGMA integrity_check = ok`, and `PRAGMA foreign_key_check = 0` issues.

---

## 3. Transactional Integrity & Crash Recovery

- **Atomic Scan Persistence**: `saveScanResult()` wraps deletion of stale rows, `scans` update, all `scan_findings` inserts, and all `scan_finding_perspectives` inserts inside a single `BEGIN IMMEDIATE ... COMMIT` transaction with `ROLLBACK` on any error.
- **Persistent Lifecycle States**: Scans persist explicit lifecycle transitions (`queued`, `initializing`, `running`, `cancelling`, `completed`, `partial`, `failed`, `interrupted`, `cancelled`).
- **Startup Crash Recovery (`REC-01`)**:
  - Simulated an unexpected process crash with 3 active scans in `queued`, `initializing`, and `running` states plus 1 completed (`partial`) scan.
  - On restart (`ScanSessionManager.initialize()`), recovery completed in **3.62 ms**, transitioning all 3 in-flight scans to `interrupted`, preserving the completed scan intact, and leaving `0` active scans stuck in flight.
- **Active Scan Cancellation (`REC-02`)**:
  - Cancelling an active scan transitioned it cleanly through `cancelling` → `AbortController.abort()` → `cancelled` in **27.51 ms**, leaving **0** lingering Python AST worker subprocesses.

---

## 4. Verified Backup & Restore Subsystem (`sqliteBackupManager.ts`)

Implemented WAL-safe local backup and verified restore usable via both CLI (`npm run sentinel:backup` / `sentinel:backups` / `sentinel:restore`) and authenticated local API (`GET /api/storage/backups`, `POST /api/storage/backup`, `POST /api/storage/restore`):

1. **Creation**: Executes `PRAGMA wal_checkpoint(PASSIVE)` followed by atomic `VACUUM INTO ?` into a timestamped file under `./data/backups/`.
2. **Verification**: Computes SHA-256 checksum, writes `.meta.json` sidecar, opens the backup read-only, runs `PRAGMA integrity_check` and `PRAGMA foreign_key_check`, and verifies required Sentinel schema tables exist.
3. **Retention Pruning**: Retains the latest `N` standard backups (default `10`, via `SENTINEL_BACKUP_RETENTION`) while always preserving `recovery-pre-restore-*` snapshots.
4. **Safe Restore with Automatic Rollback**:
   - Rejects restore requests while scans are active (`409 Conflict`).
   - Validates backup filename against strict path-traversal allowlist (`^[A-Za-z0-9._-]+\.sqlite$`) and `baseDir + path.sep` containment.
   - Verifies backup integrity and SHA-256 sidecar BEFORE touching the live database.
   - Automatically captures a mandatory `recovery-pre-restore-*.sqlite` snapshot of the current database before replacement.
   - Cleans up stale `-wal` and `-shm` sidecars, replaces the live DB atomically, reopens the repository, and verifies post-restore integrity. If post-restore verification fails, automatically rolls back to the pre-restore recovery snapshot.

---

## 5. Backup & Restore Drill Results (9 / 9 Passed)

Source: `evaluation/results/phase-13/backup-restore-test-results.json`

| Drill ID | Scenario | Outcome | Key Evidence |
|---|---|---|---|
| `DRILL-01` | Create & verify WAL-safe backup (`VACUUM INTO` + SHA-256 + `integrity_check` + `foreign_key_check`) | **PASS** | 90,112 bytes, 1 scan row, SHA-256 verified |
| `DRILL-02` | Reject non-SQLite text file during validation | **PASS** | Validation failed safely before any DB mutation |
| `DRILL-03` | Reject truncated/corrupted SQLite file (96 bytes) | **PASS** | Header/integrity check rejected corrupted file |
| `DRILL-04` | Reject missing backup path | **PASS** | Returned clear not-found error |
| `DRILL-05` | Reject backup with tampered SHA-256 checksum sidecar | **PASS** | `checksumMatched: false`, restore blocked |
| `DRILL-06` | Block directory traversal filename (`../sentinel.sqlite`) | **PASS** | Rejected by `resolveSafeBackupPath()` |
| `DRILL-07` | Restore valid backup with pre-restore recovery snapshot & exact row rollback | **PASS** | Created `recovery-pre-restore-*.sqlite`, rolled back extra scan row, `integrityOk: true` |
| `DRILL-08` | Retention pruning trims old standard backups while preserving recovery snapshots | **PASS** | Pruned 6 old backups, retained recovery snapshot |
| `DRILL-09` | Restored schema `v001` database migrates cleanly to `v002` | **PASS** | `migrationVersion: "002"`, `integrityOk: true` |

---

## 6. Database Growth & Post-Benchmark Integrity

After executing all 6 performance benchmark workloads (6 scans, 47 findings stored in a fresh SQLite DB):
- Main DB + WAL combined footprint: **~921 KB** (`sizeKb: 4` pre-checkpoint + `walSizeKb: 917.4`, compacting to ~90–250 KB after `VACUUM INTO` / checkpoint).
- `PRAGMA integrity_check`: **OK** (`integrityOk: true`).
- `PRAGMA foreign_key_check`: **0 issues**.
- Open file descriptors: **32 before / 32 after** (zero descriptor leaks).
