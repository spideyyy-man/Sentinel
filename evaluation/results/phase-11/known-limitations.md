# Sentinel Phase 11 — Known Limitations & Scope Boundaries

Generated: 2026-11-28T10:27:04.100Z
Scanner Version: 1.6.0-phase11

## 1. Ecosystem Scope
- Supported production analysis ecosystems remain strictly **JavaScript/TypeScript** (Node.js/Express, React) and **Python 3** (Django, Flask, FastAPI, Starlette).
- Other languages (PHP, Java, Go, Ruby, Rust, C#) are explicitly reported as unsupported in `AnalysisCompleteness` and are not silently ignored.

## 2. Static Configuration Resolution Limits
- **Dynamic runtime configuration**: Settings computed via `importlib.import_module(dynamic_name)`, `getattr(obj, runtime_key)`, external secret managers (AWS Secrets Manager, HashiCorp Vault), Kubernetes ConfigMaps/Secrets, or runtime database lookups cannot be resolved statically. Sentinel records these transparently under `configurationCoverage.unresolvedDynamicConfigs` rather than guessing.
- **External reverse-proxy / CDN security headers**: Security headers injected outside the repository (Cloudflare, AWS CloudFront, corporate ingress controllers not checked into the repo) are classified as `Not Configured in App` or `Unknown` rather than assuming they are missing in production unless an in-repo proxy config (`nginx.conf`, `vercel.json`, `netlify.toml`, `_headers`, `next.config.*`) is present.
- **Complex Starlette / FastAPI middleware factories**: Middleware registered dynamically inside higher-order factory wrappers across multiple files may not have their full runtime stack order resolved.

## 3. Template & Data-Flow Analysis Limits
- **Complex JavaScript expressions inside HTML event handlers**: Deeply nested JS template literals or multi-line inline scripts with custom template tags remain conservative; `|escapejs` is recognized strictly inside quoted JavaScript string literals and is never treated as safe in unquoted JS contexts.
- **Partial redirect guards**: `urlsplit(url).netloc == ""` without explicit scheme and leading-backslash rejection is intentionally reported as `Low` / `Needs Review` rather than `Confirmed` or suppressed, reflecting browser backslash-normalization edge cases.

## 4. Verified Remediation & Patch Proposal Limits
- **No arbitrary code execution**: Sentinel never executes user repositories, unit test suites, or containers during verification. Verification relies strictly on static rescanning with parser, coverage, positive-control, and negative-control regression guards.
- **No automatic disk mutation**: Approved patches execute strictly against an in-memory session snapshot; developers must apply or export reviewed changes to their local repository explicitly.
- **Structural refactors refused honestly**: Multi-file architectural changes (SQL query parameterization across ORMs, redesigning object-level authorization checks, replacing authentication flows) intentionally return `canAutoPatch: false` with evidence-backed manual steps rather than emitting brittle or unsafe patches.
- **Ephemeral session snapshots**: In-memory ingestion snapshots for non-sample uploads use a bounded LRU cache (max 32 snapshots) so very old historical scans from prior server restarts gracefully report snapshot unavailability instead of guessing.

## 5. Blind Evaluation & Real-World Snapshot Notes
- Blind held-out datasets (`python-heldout-v3`, `js-ts-heldout-v1`) were frozen prior to single-shot evaluation and NEVER tuned afterward. Any false positives or false negatives observed on those corpora are documented transparently in `phase-11-metrics.json` and `phase-11-report.md`.
- Full third-party GitHub repository snapshot archives are not stored inside this workspace cache (0 cached on disk out of 40 manifest entries); Phase 10 verified triage evidence is preserved intact and named reassessments are transparently tagged by verification mode.
