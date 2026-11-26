-- Sentinel V1 PostgreSQL Initial Schema (Migration 001)
-- Non-destructive, idempotent DDL suitable for Cloud SQL PostgreSQL 15+

CREATE TABLE IF NOT EXISTS schema_migrations (
  version TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  checksum TEXT NOT NULL,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS workspace_sessions (
  token_hash TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL UNIQUE,
  created_at TIMESTAMPTZ NOT NULL,
  last_seen_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
  scan_id TEXT PRIMARY KEY,
  owner_workspace_id TEXT NOT NULL,
  project_name TEXT NOT NULL,
  source_type TEXT NOT NULL,
  mode TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  completed_at TIMESTAMPTZ,
  duration_ms INTEGER,
  error_message TEXT,
  stages_json TEXT NOT NULL,
  project_json TEXT,
  coverage_json TEXT,
  engines_json TEXT,
  perspectives_json TEXT,
  severity_totals_json TEXT,
  verification_totals_json TEXT,
  code_quality_json TEXT,
  limitations_json TEXT,
  ai_available BOOLEAN NOT NULL DEFAULT FALSE,
  report_meta_json TEXT
);

CREATE TABLE IF NOT EXISTS scan_findings (
  scan_id TEXT NOT NULL,
  finding_id TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  severity TEXT NOT NULL,
  confidence TEXT NOT NULL,
  verification_status TEXT NOT NULL,
  primary_file TEXT NOT NULL,
  primary_line INTEGER NOT NULL,
  sort_order INTEGER NOT NULL,
  finding_json TEXT NOT NULL,
  PRIMARY KEY (scan_id, finding_id),
  FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scan_finding_perspectives (
  scan_id TEXT NOT NULL,
  finding_id TEXT NOT NULL,
  perspective_id TEXT NOT NULL,
  category_code TEXT NOT NULL,
  PRIMARY KEY (scan_id, finding_id, perspective_id, category_code),
  FOREIGN KEY (scan_id, finding_id) REFERENCES scan_findings(scan_id, finding_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS rate_limit_buckets (
  bucket_key TEXT PRIMARY KEY,
  window_start_ms BIGINT NOT NULL,
  request_count INTEGER NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scans_owner_created ON scans(owner_workspace_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_status_updated ON scans(status, updated_at);
CREATE INDEX IF NOT EXISTS idx_findings_scan_sev ON scan_findings(scan_id, severity, verification_status);
CREATE INDEX IF NOT EXISTS idx_finding_persp ON scan_finding_perspectives(scan_id, perspective_id);
CREATE INDEX IF NOT EXISTS idx_rate_limit_updated ON rate_limit_buckets(updated_at);
