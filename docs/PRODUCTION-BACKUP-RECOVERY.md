# Sentinel V1 — Production Backup & Recovery Runbook

## 1. Honest Current State
- **Cloud SQL PostgreSQL is NOT currently provisioned in this preview container.** Automated cloud backups and Point-in-Time Recovery (PITR) are **not active** until a staging/production Cloud SQL PostgreSQL instance is provisioned by the deployment owner.
- This runbook defines the exact backup, recovery, and verification procedures for both:
  1. **Production PostgreSQL (Cloud SQL for PostgreSQL)** — recommended and required for multi-instance Cloud Run deployments.
  2. **Single-Instance SQLite WAL** — local development and explicit single-instance opt-in only.

---

## 2. Production PostgreSQL (Cloud SQL) Backup Architecture

### 2.1 Automated Backups & PITR
Configure Cloud SQL for PostgreSQL with:
- **Automated daily backups**: enabled during low-traffic maintenance window (e.g., `03:00 UTC`), retaining at least **14 daily backups** (or aligning with your compliance retention window).
- **Point-in-Time Recovery (PITR)**: enabled with **7 days of transaction log (WAL) retention**.
- **Deletion protection**: enabled on the production Cloud SQL instance (`--deletion-protection`).

```bash
gcloud sql instances patch sentinel-pg-prod \
  --backup-start-time=03:00 \
  --retained-backups-count=14 \
  --enable-point-in-time-recovery \
  --retained-transaction-log-days=7 \
  --deletion-protection
```

### 2.2 Logical Backup & Verification (`pg_dump` / `pg_restore`)
Before major schema changes or release upgrades, take a verified logical snapshot:

```bash
# Create compressed custom-format dump (never echo PGPASSWORD in logs or shell history)
pg_dump --format=custom --no-owner --no-privileges \
  --dbname="$DATABASE_URL" \
  --file="sentinel-prod-$(date -u +%Y%m%dT%H%M%SZ).dump"

# Verify archive integrity without restoring
pg_restore --list "sentinel-prod-*.dump" > /dev/null
```

### 2.3 Restore Drill Procedure (Run Quarterly & Before Major Upgrades)
1. Provision an isolated **staging** Cloud SQL instance (or clone via `gcloud sql instances clone sentinel-pg-prod sentinel-pg-restore-drill --point-in-time=<RFC3339>`).
2. Point a staging Sentinel revision at the cloned instance.
3. Verify:
   - `GET /api/ready` returns `HTTP 200` with `storage.engine === "postgresql"` and `storage.ok === true`.
   - `schema_migrations` reflects the expected migration version (`001`+).
   - Historical scan records, findings, and perspective mappings hydrate accurately without duplicate finding IDs.
   - Any scans that were `status = 'running'` at snapshot time are automatically transitioned to `status = 'interrupted'` on boot (never falsely reported as completed).
4. Record restore duration and destroy the temporary drill instance after verification.

---

## 3. Single-Instance SQLite WAL Backup Procedure

> **WARNING**: Never copy a live `sentinel.sqlite` file with `cp` while Sentinel is running. SQLite WAL mode stores active transactions in `sentinel.sqlite-wal` and `sentinel.sqlite-shm`; a raw file copy can produce a corrupted database.

### 3.1 Safe Online Backup Methods
1. **Using Sentinel's built-in WAL-safe helper** (`backupSqliteDatabase(source, dest)` in `server/storage/scanRepository.ts`), which executes SQLite's atomic `VACUUM INTO` command from a read-only connection.
2. **Using the SQLite CLI online backup API**:
   ```bash
   sqlite3 /var/lib/sentinel/sentinel.sqlite ".backup '/var/backups/sentinel/sentinel-$(date -u +%Y%m%dT%H%M%SZ).sqlite'"
   ```

### 3.2 SQLite Restore Procedure
1. Stop the single Sentinel instance cleanly (`SIGTERM`) so active scans are marked `interrupted` and WAL frames flush cleanly.
2. Move existing `sentinel.sqlite`, `sentinel.sqlite-wal`, and `sentinel.sqlite-shm` aside.
3. Copy the verified backup `.sqlite` file into `SENTINEL_DB_PATH`.
4. Start Sentinel and verify `GET /api/ready` returns `200` and `PRAGMA integrity_check` passes.

### 3.3 SQLite Operational Limitations
- Local container filesystems on Cloud Run are **ephemeral**; container restarts or new revisions discard local disk state.
- SQLite does **not** support concurrent horizontal scaling across multiple instances.

---

## 4. Target RPO / RTO & Data Retention Honesty

| Storage Tier | Target RPO | Target RTO | Multi-Instance Durable |
| :--- | :--- | :--- | :--- |
| Cloud SQL PostgreSQL (PITR enabled) | <= 5 minutes | <= 30 minutes | Yes |
| Single-Instance SQLite WAL (persistent disk) | Last scheduled `.backup` | <= 15 minutes | No |

### Important Deletion vs. Backup Retention Disclosure
- Deleting a scan via `DELETE /api/scan/:scanId` or automatic retention cleanup (`SENTINEL_SCAN_RETENTION_HOURS`, default 168h / 7 days) immediately deletes the scan, findings, and perspective mappings from the **live database**.
- Point-in-time backups taken prior to deletion retain encrypted snapshots until those backups expire according to your configured backup retention window (e.g., 14 days).
- Uploaded ZIP/folder source archives are parsed in memory and are **not** stored in the database; only structured findings, redacted code evidence snippets (with sensitive literals masked), coverage metrics, and metadata are persisted.
