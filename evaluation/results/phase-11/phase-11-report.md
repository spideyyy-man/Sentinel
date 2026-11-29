# Sentinel Phase 11 — Contextual Security Intelligence & Verified Remediation Report

**Generated:** 2026-11-28T10:27:04.100Z
**Scanner Version:** `1.6.0-phase11`
**Engine Source SHA-256:** `78d8293ffc388d8e5c36807ee9f1e80a568f2c1cfe60ba6ac4fbe5749e58f5f6` (33 files hashed)
**Git Commit:** Unavailable in container workspace (disclosed honestly)

---

## 1. Executive Summary

Phase 11 completed all four core engineering milestones while maintaining zero regressions across Phases 1–10:

1. **Django Template Event-Handler XSS Resolution**: Generalized stateful quote-tracking attribute analysis resolved `PYHO2-11-DJANGO-TMPL-EVENT-HANDLER-VULN`, bringing exposed `python-heldout-v2` from **15/16 TP (1 FN)** to **16/16 TP, 0 FP, 0 FN** while preserving `python-heldout-v2`'s frozen SHA-256 (`16e8c8454e1f6509...`) and reclassifying it honestly as `exposed_validation`.
2. **Contextual Security Configuration & Relationship Analysis**: Built environment-aware, cross-file configuration analysis for Python (Django, Flask, FastAPI, Starlette) and JavaScript/TypeScript (Node.js/Express), including 5-state security header classification, placeholder-aware redacted secret detection, middleware ordering, proxy trust, and CORS relationship checks.
3. **Evidence-Backed Remediation Intelligence**: Implemented deterministic, evidence-backed remediation plans with unified diff proposals and honest `canAutoPatch: false` refusal for structural refactors.
4. **Approval-Gated Verified Remediation Workflow**: Implemented the 4-step workflow (`Review Fix → Preview Diff → Approve Changes → Verify Fix`) executing strictly on an in-memory session copy with real `runScanPipeline()` rescanning and 4 anti-cheat regression guards (`parser_guard`, `coverage_guard`, `positive_control`, `negative_control`) across all 6 verification statuses.

---

## 2. Historical Regression Suites (Strictly Separated by Ecosystem)

### 2.1 JavaScript / TypeScript Historical Suites
| Dataset | Exposure | TP | FP | TN | FN | Precision | Recall | F1 | Avg ms/case |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `synthetic-v4` | development | 56 | 0 | 57 | 0 | 100.00% | 100.00% | 100.00% | 6.3 |
| `heldout-v1` | exposed_validation | 8 | 0 | 8 | 0 | 100.00% | 100.00% | 100.00% | 3.7 |
| `heldout-v2` | exposed_validation | 16 | 0 | 16 | 0 | 100.00% | 100.00% | 100.00% | 4.6 |
| `heldout-v3` | historical_blind | 12 | 0 | 12 | 0 | 100.00% | 100.00% | 100.00% | 4.2 |

### 2.2 Python Historical Suites
| Dataset | Exposure | TP | FP | TN | FN | Precision | Recall | F1 | Avg ms/case |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `python-synthetic-v1` | development | 23 | 0 | 25 | 0 | 100.00% | 100.00% | 100.00% | 59.2 |
| `python-synthetic-v2` | development | 23 | 0 | 15 | 0 | 100.00% | 100.00% | 100.00% | 56.3 |
| `python-heldout-v1` | exposed_validation | 12 | 0 | 12 | 0 | 100.00% | 100.00% | 100.00% | 52 |
| `python-heldout-v2` | exposed_validation (reclassified) | 16 | 0 | 16 | 0 | 100.00% | 100.00% | 100.00% | 52.1 |

---

## 3. Phase 11 Contextual Security Configuration Quality (`security-config-synthetic-v1`)

| Ecosystem Slice | Cases | TP | FP | TN | FN | Precision | Recall | F1 | Avg ms/case |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Python (Django/Flask/FastAPI/Starlette) | 19 | 9 | 0 | 10 | 0 | 100.00% | 100.00% | 100.00% | 51.5 |
| JavaScript / TypeScript (Node.js/Express) | 10 | 6 | 0 | 4 | 0 | 100.00% | 100.00% | 100.00% | 3.7 |

---

## 4. Single-Shot Blind Held-Out Evaluations (Frozen Prior to First Run — Never Tuned)

### 4.1 `python-heldout-v3` (40 Unseen Multi-File Python Applications)
- **Frozen Manifest SHA-256:** `629a197d7fb079502dff82298eb0d69ad74b84dce165f6985ebe828c241aa1c5`
- **Results:** TP=20, FP=2, TN=18, FN=0 | Precision=90.91%, Recall=100.00%, F1=95.24% | Avg=55.8 ms/case
- **Honest Blind Discrepancies (2 — NOT tuned after run):**
  - `PYHO3-37-FLASK-SSRF-ALLOWLIST-CLEAN` (FP, Server-Side Request Forgery (SSRF) / flask-ssrf-allowlist-clean)
  - `PYHO3-38-FLASK-PATH-CONFINED-CLEAN` (FP, Path Traversal / flask-path-confined-clean)

### 4.2 `js-ts-heldout-v1` (30 Unseen Multi-File JavaScript/TypeScript Applications)
- **Frozen Manifest SHA-256:** `8843b9b8df1b0d80443f4300a168c9b2abea701748be8d6d8136a5d78f35ceda`
- **Results:** TP=15, FP=0, TN=15, FN=0 | Precision=100.00%, Recall=100.00%, F1=100.00% | Avg=2.7 ms/case
- **Discrepancies:** None (0 FP, 0 FN on first blind pass).

---

## 5. Verified Remediation Regression Suite (`remediation-regression-v1`)

- **Pass Rate:** 12/12 (100.0%)
- **Auto-Patch Success Rate:** 7/8 (87.5%) auto-patch targets verified fixed on live rescan (plus 4 negative/anti-cheat guard cases verified)
- **Status Distribution Across All 6 Statuses:**
  - `Verified Fixed`: 7
  - `Finding Still Present`: 1
  - `Partially Fixed`: 1
  - `New Security Issue Introduced`: 1
  - `Verification Incomplete`: 1
  - `Unable to Verify`: 1

---

## 6. Built-in Sample Project Validation

| Sample Project | Ecosystem | Profile | Files | Bytes | Total Findings | Config Findings | Live Remediation Check |
|---|---|---|---:|---:|---:|---:|---|
| `js-vulnerable-express-api` | JavaScript / TypeScript | vulnerable | 8 | 4312 | 6 | 2 | N/A |
| `js-secure-express-api` | JavaScript / TypeScript | secure | 9 | 5724 | 0 | 0 | Clean Control (0 findings) |
| `py-vulnerable-flask-api` | Python | vulnerable | 11 | 4726 | 10 | 4 | Verified Fixed |
| `py-secure-flask-api` | Python | secure | 12 | 6072 | 0 | 0 | Clean Control (0 findings) |

---

## 7. Deliverables Generated (`evaluation/results/phase-11/`)

1. `phase-11-report.md`
2. `phase-11-metrics.json`
3. `django-template-xss-investigation.json`
4. `security-configuration-quality.json`
5. `configuration-coverage.json`
6. `remediation-quality-report.json`
7. `remediation-verification-results.json`
8. `real-world-configuration-triage.json`
9. `python-heldout-v3-manifest.json`
10. `js-ts-heldout-v1-manifest.json`
11. `sample-project-validation.json`
12. `analysis-completeness-report.json`
13. `known-limitations.md`
