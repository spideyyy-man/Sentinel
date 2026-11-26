# Sentinel — Comprehensive Security Evaluation Lab

Local, reproducible, zero-cloud security evaluation harness designed for single-user Windows and POSIX developer workstations.

## Quick Commands

```bash
# Quick repeatable evaluation (synthetic corpus + NodeGoat & Juice Shop + 10 seeded GitHub repos)
npm run sentinel -- eval --profile quick

# Full evaluation (synthetic corpus + all curated benchmarks + 14 seeded GitHub repos)
npm run sentinel -- eval --profile full

# Synthetic fixtures only (fast deterministic check, offline)
npm run sentinel -- eval --profile fixtures

# Single GitHub repository at its recorded commit SHA
npm run sentinel -- eval --repository OWASP/NodeGoat

# Filter synthetic corpus by vulnerability category
npm run sentinel -- eval --category injection

# Re-run exact recorded commits & seed for regression validation
npm run sentinel -- eval --profile regression --seed 20260401

# Compare two completed runs (generates regression-report.md & regression-diff.json)
npm run sentinel -- eval --compare <baseline-run-id> <candidate-run-id>

# Print the latest evaluation summary report
npm run sentinel -- eval --report latest
```

*(If linked globally via `npm link`, you may also invoke `sentinel eval --profile quick` directly.)*

## Directory Layout

- `evaluation/config/` — Profiles, reproducible seed defaults, resource limits, and curated OWASP/DVWA benchmark catalog.
- `evaluation/repositories/` — Seeded GitHub discovery/download engine, safe ZIP extraction, `manifest.json`, and gitignored commit-pinned `snapshots/`.
- `evaluation/fixtures/` — Controlled positive/negative synthetic fixtures (direct, reassignment, multi-file, object properties, destructuring, sanitizers, false-positive controls, and explicitly unsupported categories).
- `evaluation/ground-truth/` — Evidence-backed ground truth separating `static_detectable`, `runtime_only`, `config_deployment`, `business_logic`, and `unsupported` cases.
- `evaluation/adapters/` — Optional independent security tool adapters (`semgrep`, `gitleaks`, `osv-scanner`, `trivy`, `codeql`, `owasp-zap`) with honest unavailable reporting.
- `evaluation/runners/` — Production-pipeline orchestrator (`runScanPipeline`), static security test discovery, metrics engine, and 9-artifact report generator.
- `evaluation/results/<run-id>/` — Generated report bundles (`summary.md`, `results.json`, `repository-manifest.json`, `findings.csv`, `benchmark-results.csv`, `vulnerability-coverage.json`, `external-tool-comparison.json`, `execution-log.txt`, `limitations.md`).
- `evaluation/tests/` — Scanner self-tests, mutation testing, and parser/boundary fuzz tests.

## Non-Negotiable Safety Policy

1. **Random GitHub repositories are NEVER executed**: no `npm install`, `pip install`, postinstall scripts, build commands, servers, or downloaded test suites are ever run.
2. **Safe Snapshot Extraction**: rejects path traversal (`..`, absolute paths, Windows drive letters, JSZip `unsafeOriginalName`), Unix symlinks (`0o120000`), binary payloads, oversized files (`>1.5 MB`), and zip bombs.
3. **Evaluation Isolation**: evaluation runs invoke `runScanPipeline()` directly in-process and write strictly to `evaluation/results/`, completely separate from Sentinel's normal user workspace database (`data/sentinel.db`).
4. **Honest Metrics**:
   - Unsupported languages (Java, PHP, Go, Python) and non-static flaws (`runtime_only`, `business_logic`) are **excluded** from Sentinel FN counts and reported separately.
   - Randomly sampled real-world repositories have **no verified ground truth** and are reported strictly as **candidates requiring manual triage** (never fabricated FP/FN percentages).
   - Zero denominators in Precision/Recall/F1/Specificity/FPR/FNR return explicit `N/A` displays.
