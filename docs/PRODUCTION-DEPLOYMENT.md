# Sentinel V1 — Production Deployment Profile & Staging Acceptance Checklist

## 1. Detected Hosting Environment & Target Architecture
Inspection of the current runtime confirms **Google Cloud Run** (`K_SERVICE`, `K_REVISION`, `CLOUD_RUN_TIMEOUT_SECONDS`, HTTPS reverse proxy via `X-Forwarded-Proto`) with **Node.js v22.x**.

Because Cloud Run container filesystems are ephemeral and instances scale horizontally, the recommended production topology is:
- **Compute**: Google Cloud Run (managed container running `NODE_ENV=production node dist/server.mjs`).
- **Database**: Google Cloud SQL for PostgreSQL 15+ connected via Cloud SQL Auth Proxy Unix socket (`/cloudsql/<PROJECT>:<REGION>:<INSTANCE>`) or private VPC `DATABASE_URL`.
- **Secrets**: Google Cloud Secret Manager mounted as environment variables at runtime (never baked into images, `.env`, or Vite client bundles).
- **Rate Limiting**: Shared PostgreSQL `rate_limit_buckets` table (automatically activated when `PostgresScanRepository` is active—no separate Redis cluster required for V1).

> **Multi-Instance SSE Behavior**: Real-time SSE progress streams (`/api/scan/:scanId/events`) emit from the instance executing the scan. In multi-instance Cloud Run deployments, enable Cloud Run `--session-affinity` so EventSource reconnects hit the same instance; if a client connects to a different instance mid-scan, the frontend automatically falls back to polling `GET /api/scan/:scanId` backed by shared PostgreSQL state.

---

## 2. Mandatory & Optional Environment Variables

### Mandatory in Production (`NODE_ENV=production`)
| Variable | Purpose | Failure Behavior if Missing/Invalid |
| :--- | :--- | :--- |
| `NODE_ENV=production` | Enables static bundle serving & strict production checks | Defaults to development |
| `SENTINEL_SESSION_SECRET` | Minimum 32-char random HMAC key for workspace cookie digests & CSRF token derivation | `/api/ready` returns `503` (never silently auto-generated per restart) |
| `DATABASE_URL` **OR** (`CLOUD_SQL_CONNECTION_NAME` + `PGUSER` + `PGPASSWORD` + `PGDATABASE`) | Shared PostgreSQL connection | `/api/ready` returns `503` (never silently falls back to local SQLite) |

### Explicit Single-Instance SQLite Opt-In (Non-Clustered Production Only)
Only if intentionally deploying a **single instance** (`--max-instances=1`) with attached persistent volume:
- `SENTINEL_STORAGE_PROVIDER=sqlite`
- `SENTINEL_ALLOW_SINGLE_INSTANCE_SQLITE=true`
- `SENTINEL_DB_PATH=/mnt/sentinel-data/sentinel.sqlite`

### Optional Integrations & Tuning
| Variable | Default | Notes |
| :--- | :--- | :--- |
| `APP_URL` | — | Canonical HTTPS origin allowed by CORS/Origin guard |
| `SENTINEL_TRUST_PROXY` | unset | Proxy hops whose `X-Forwarded-For` is trusted for per-IP limits; Cloud Run needs `1` |
| `GEMINI_API_KEY` | unset | Enables optional on-demand finding walkthroughs; deterministic guidance always works without it |
| `GITHUB_TOKEN` | unset | Increases GitHub API rate limit; never exposed to browser or logs |
| `SENTINEL_PG_POOL_MAX` | `10` | Keep `max_instances * SENTINEL_PG_POOL_MAX < Cloud SQL max_connections - 15` |
| `SENTINEL_MAX_ACTIVE_SCANS_PER_WORKSPACE` | `2` | Per-workspace concurrent scan cap |
| `SENTINEL_MAX_GLOBAL_ACTIVE_SCANS` | `6` | Per-instance global concurrent scan cap |
| `SENTINEL_SCAN_RATE_LIMIT_MAX` | `40` | Max scan creations per workspace per 5 minutes |
| `SENTINEL_GEMINI_RATE_LIMIT_MAX` | `15` | Max Gemini explain calls per workspace per 5 minutes |
| `SENTINEL_SCAN_RETENTION_HOURS` | `168` | Automatic retention cleanup window (7 days) |
| `SENTINEL_MAX_STORED_SCANS` | `200` | Max non-running scans retained |
| `SENTINEL_ENABLE_NATIVE_SCANNERS` | `true` | Only executes if `semgrep`/`gitleaks` are pre-installed in container |
| `SENTINEL_SEMGREP_CONFIG` | unset | Path to pinned local offline Semgrep ruleset (prevents runtime downloads) |

---

## 3. Cloud Run & Secret Manager Deployment Commands

### 3.1 Create Secrets in Google Secret Manager
```bash
# Generate 48-byte random session secret
openssl rand -base64 48 | tr -d '\n' | gcloud secrets create sentinel-session-secret --data-file=-

# Store PostgreSQL password (or full DATABASE_URL)
printf '%s' "$PG_PASSWORD" | gcloud secrets create sentinel-pg-password --data-file=-
```

### 3.2 Connection Pool Sizing Formula
For a Cloud SQL `db-f1-micro` / `db-g1-small` (typically `max_connections = 25–100`) or `db-custom-2-7680` (`max_connections = 200`):
- Reserve 15 connections for admin/migrations/monitoring.
- Example: `max_connections = 100`, `--max-instances=5` -> set `SENTINEL_PG_POOL_MAX=10` (`5 * 10 = 50 < 85`).

### 3.3 Deploy to Cloud Run
```bash
gcloud run deploy sentinel-v1 \
  --source . \
  --region us-central1 \
  --allow-unauthenticated \
  --session-affinity \
  --min-instances 0 \
  --max-instances 5 \
  --concurrency 40 \
  --timeout 180 \
  --add-cloudsql-instances "PROJECT_ID:REGION:INSTANCE_NAME" \
  --set-env-vars "NODE_ENV=production,SENTINEL_STORAGE_PROVIDER=postgres,CLOUD_SQL_CONNECTION_NAME=PROJECT_ID:REGION:INSTANCE_NAME,PGDATABASE=sentinel,PGUSER=sentinel_app,SENTINEL_PG_POOL_MAX=10,SENTINEL_TRUST_PROXY=1,APP_URL=https://sentinel.example.com" \
  --set-secrets "SENTINEL_SESSION_SECRET=sentinel-session-secret:latest,PGPASSWORD=sentinel-pg-password:latest,GEMINI_API_KEY=sentinel-gemini-key:latest"
```

### 3.4 Optional Pre-Installed Native Scanners (Pinned Container Layer)
Sentinel **never downloads** Semgrep or Gitleaks during user scans. To enable optional external CLI scanning in production, pre-install pinned versions at container image build time and bundle an offline ruleset:
```dockerfile
# Example optional pinned layer (never executed via shell; invoked via execFile only)
ARG GITLEAKS_VERSION=8.24.2
RUN curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
    | tar -xz -C /usr/local/bin gitleaks && chmod 0755 /usr/local/bin/gitleaks
# For Semgrep, install pinned wheel + copy local offline YAML rules to /opt/sentinel/semgrep-rules
# and set SENTINEL_SEMGREP_CONFIG=/opt/sentinel/semgrep-rules
```
If neither binary is installed, Sentinel honestly reports `external-semgrep-gitleaks: unavailable` and executes its built-in Babel TypeScript/JSX AST analyzer, bounded inter-procedural taint engine, config/secret rules, and OSV dependency engine.

---

## 4. Schema Migrations & Existing SQLite Data Migration
- Versioned non-destructive migrations live in `server/storage/migrations/001_initial_schema.sql` and `server/storage/migrations.ts`.
- Migrations run idempotently via `applyPostgresMigrations()` on `PostgresScanRepository.initialize()` (tracked in `schema_migrations`).
- To migrate an existing local SQLite database to PostgreSQL safely (read-only source, idempotent target):
  ```bash
  DATABASE_URL="postgres://..." npm run migrate:sqlite-to-pg -- ./data/sentinel.sqlite
  ```

---

## 5. Data Privacy, Storage & Retention Lifecycle
1. **Uploaded ZIP & Folder Archives**: Received via `multer.memoryStorage()` only. Never written to `public/`, never executed, and released from memory immediately after ingestion.
2. **Optional Native Scanners**: If pre-installed, files are written only to an isolated `0o700` `os.tmpdir()` workspace and unconditionally deleted in a `finally` block.
3. **Database Persistence**: Stores workspace token HMAC digests (never raw cookies), scan metadata, coverage metrics, and deduplicated findings with **masked** code snippets.
4. **Optional Gemini Explanations**: Triggered only on explicit user click; sends only redacted finding metadata and masked evidence snippets (never raw archives or unmasked secrets).
5. **Deletion & Retention**: `DELETE /api/scan/:scanId` removes live database rows immediately; automatic cleanup purges non-running scans older than `SENTINEL_SCAN_RETENTION_HOURS`. Prior database backups retain snapshots until backup expiry.
6. **Observability**: Structured JSON logs (`server/observability/logger.ts`) redact secrets, cookies, tokens, and source code. `GET /api/metrics` exposes only aggregate operational counters and latency statistics.

---

## 6. Rollback Procedure
1. All Sentinel V1 migrations are **additive and non-destructive** (`CREATE TABLE IF NOT EXISTS`, `CREATE INDEX IF NOT EXISTS`).
2. To roll back an application release without downtime:
   ```bash
   gcloud run services update-traffic sentinel-v1 --to-revisions=PREVIOUS_GOOD_REVISION=100 --region=us-central1
   ```
3. Verify `GET /api/health` (`200`), `GET /api/ready` (`200`), and `GET /api/metrics` (`200`).

---

## 7. Staging Acceptance Checklist (23-Point Release Gate)

### Verified Locally / Automated in Codebase
- [x] **1. Production build succeeds cleanly** (`npm run build` produces `dist/index.html` + `dist/server.mjs`, `tsc --noEmit` passes with 0 errors).
- [x] **2. Full automated test suite passes** (`scanner.test.ts`, `phase1.test.ts`, `phase2.test.ts`, `phase3.test.ts`, `phase4.test.ts`, `phase5.test.ts`).
- [x] **3. Fail-closed production secret enforcement** (`SENTINEL_SESSION_SECRET` missing/weak -> `/api/ready` returns `503`).
- [x] **4. Fail-closed production storage enforcement** (missing PostgreSQL config in prod -> `/api/ready` returns `503`, zero silent fallback to SQLite).
- [x] **5. PostgreSQL `ScanRepository` adapter & idempotent migrations** implemented and verified against contract tests.
- [x] **6. SQLite-to-PostgreSQL non-destructive migration utility** implemented and verified.
- [x] **7. Anonymous workspace cookie hardening** (`HttpOnly`, 256-bit token, rolling renewal, `Secure; SameSite=None; Partitioned` on HTTPS, `SameSite=Lax` on local HTTP).
- [x] **8. Layered CSRF protection** (`Origin` + `Sec-Fetch-Site` + session-bound `X-Sentinel-CSRF` token verified via `timingSafeEqual` on cookie-authenticated mutations).
- [x] **9. Workspace isolation enforced** across every scan, SSE, findings, coverage, report export, Gemini explain, and delete route (`403` without leaking metadata).
- [x] **10. Scan concurrency & rate-limit governance** (per-workspace max active scans, global active scan cap, scan creation rate limit, dedicated Gemini explanation rate limit).
- [x] **11. Optional native scanner isolation** (`execFile` only, no shell, secret masking, honest `unavailable` status when binaries absent).
- [x] **12. Structured JSON logging & `/api/metrics`** with secret/source redaction verified.
- [x] **13. Hardened JSON & HTML report exports** (HTML escaping, secret masking, self-contained CSP, honest partial disclosure).
- [x] **14. Live public GitHub read-only smoke test** (`server/engine/githubLive.test.ts`).
- [x] **15. Zero `bun audit` dependency vulnerabilities** after installing `pg` and `@types/pg`.
- [x] **16. Dev-only WebGL diagnostics stripped from production builds** (`import.meta.env.DEV`).
- [x] **17. Privacy & workspace disclosures visible in UI** (Home workspace cookie notice + Finding Detail Gemini privacy notice).

### Pending Staging Environment Execution (Requires Provisioned Cloud Infrastructure / Hardware)
- [ ] **18. Provision staging Cloud SQL PostgreSQL instance** and configure Secret Manager secrets (`SENTINEL_SESSION_SECRET`, `PGPASSWORD`).
- [ ] **19. Deploy staging Cloud Run revision** connected to Cloud SQL and verify `GET /api/ready` returns `200` with `storage.engine === "postgresql"`.
- [ ] **20. Multi-instance persistence & restart drill on Cloud Run**: create scan on Instance A, reload/restart, verify scan and findings persist across instances and in-flight restart marks `interrupted`.
- [ ] **21. Cloud SQL automated backup & PITR restore drill** into an isolated staging clone per `docs/PRODUCTION-BACKUP-RECOVERY.md`.
- [ ] **22. Native hardware GPU WebGL verification** (`/?webgl_diag=1` in dev + production verification) on a desktop hardware GPU per `docs/NATIVE-GPU-VERIFICATION.md`.
- [ ] **23. Optional Semgrep/Gitleaks container image verification** (only if deploying the optional native-scanner container profile).
