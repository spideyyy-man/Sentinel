# Sentinel Phase 10 — Python Security Depth, Template Analysis & Real-World Validation Report

- **Scanner Version**: `1.5.0-phase10`
- **Engine Source SHA-256**: `0453d607d3a93091a3acd828beee7c7e1cef6e9f3b258aa9da67b22744283908` (30 files hashed)
- **Git Commit Available**: No (.git unavailable in container; deterministic engine source SHA-256 recorded instead)
- **Evaluation Wall Time**: 25831 ms
- **Architecture**: Local, single-user Sentinel (zero cloud/SaaS dependencies; JS/TS and Python only)

---

## 1. Scientific Integrity & Dataset Classification

- **JS/TS vs Python Separation**: All JavaScript/TypeScript and Python metrics are computed and reported strictly separately.
- **Per-Category Separation**: Django SQLi, Jinja2 XSS, Django Templates XSS, and Python XXE/XML parsing are reported individually — never collapsed into an opaque blended score.
- **`python-heldout-v1` Reclassification**: Preserved untouched (frozen SHA-256 `c99768a6751e476ea81254a9c4389e754d15d40da856f6438bb8e263a783e804`), reclassified from `blind_heldout` (Phase 9) to `exposed_validation` (Phase 10) after diagnosing `PYHO-03-SQLI-DJANGO-FORMAT-VULN`.
- **Single-Shot Blind `python-heldout-v2`**: 32 independent multi-file Python apps (16 vulnerable, 16 clean controls). Manifest SHA-256 `16e8c8454e1f6509c9f772d8b69a46e1c74e8e2b6c1275bfffbe9c03281fae99` was frozen at `2026-11-27T12:14:09.991Z` **before** evaluation (`2026-11-27T12:14:22.734Z`), and detection rules were **not** modified after seeing its results.

---

## 2. Django SQLi Root-Cause Resolution (`PYHO-03`)

- **Historical Miss**: `PYHO-03-SQLI-DJANGO-FORMAT-VULN` (`python-heldout-v1`) was missed in Phase 9 because `shortName()` in `pythonTaintAnalyzer.ts` did not resolve `.format()` invoked directly on a string literal (`"SELECT ... {}".format(term)`).
- **Generalized Fix**: Extended `pythonTaintAnalyzer.ts` with literal method call resolution, per-scope constant SQL template tracking (`constStrings`), `.format_map()`, `AugAssign (+=)`, `cursor.mogrify()`, Django `connections[alias].cursor()`, `RawSQL()`, `Model.objects.raw()`, and `QuerySet.extra()` clause analysis while preserving parameterized query and ORM `filter()`/`Q()` suppression.
- **Result on `python-heldout-v1` (Exposed Validation)**: `PYHO-03` is now **TP** (Phase 9 blind: 91.7% (11/12) -> Phase 10 exposed: 100.0% (12/12), Precision 100.0% (12/12), Specificity 100.0% (12/12)).

---

## 3. Phase 10 Development (`python-synthetic-v2`) vs Single-Shot Blind (`python-heldout-v2`) Results

### 3.1 Development Corpus — `python-synthetic-v2` (38 Multi-File Python Apps)

| Domain | TP | FP | TN | FN | Precision | Recall | F1 | Specificity |
|---|---:|---:|---:|---:|---|---|---|---|
| Django SQLi | 5 | 0 | 3 | 0 | 100.0% (5/5) | 100.0% (5/5) | 100.0% | 100.0% (3/3) |
| Jinja2 Template XSS | 7 | 0 | 5 | 0 | 100.0% (7/7) | 100.0% (7/7) | 100.0% | 100.0% (5/5) |
| Django Template XSS | 5 | 0 | 1 | 0 | 100.0% (5/5) | 100.0% (5/5) | 100.0% | 100.0% (1/1) |
| Python XXE & XML Parsing | 6 | 0 | 4 | 0 | 100.0% (6/6) | 100.0% (6/6) | 100.0% | 100.0% (4/4) |
| **All python-synthetic-v2 (38 apps)** | 23 | 0 | 15 | 0 | 100.0% (23/23) | 100.0% (23/23) | 100.0% | 100.0% (15/15) |

### 3.2 Single-Shot Blind Generalisation — `python-heldout-v2` (32 Unseen Multi-File Python Apps)

| Domain | TP | FP | TN | FN | Precision | Recall | F1 | Specificity |
|---|---:|---:|---:|---:|---|---|---|---|
| Django SQLi (Blind) | 3 | 0 | 3 | 0 | 100.0% (3/3) | 100.0% (3/3) | 100.0% | 100.0% (3/3) |
| Jinja2 Template XSS (Blind) | 4 | 0 | 4 | 0 | 100.0% (4/4) | 100.0% (4/4) | 100.0% | 100.0% (4/4) |
| Django Template XSS (Blind) | 2 | 0 | 3 | 1 | 100.0% (2/2) | 66.7% (2/3) | 80.0% | 100.0% (3/3) |
| Python XXE & XML Parsing (Blind) | 4 | 0 | 4 | 0 | 100.0% (4/4) | 100.0% (4/4) | 100.0% | 100.0% (4/4) |
| **All python-heldout-v2 Blind (32 apps)** | 15 | 0 | 16 | 1 | 100.0% (15/15) | 93.8% (15/16) | 96.8% | 100.0% (16/16) |

**Blind Non-Matches Reported Honestly Without Post-Hoc Tuning (1):**
- `FN` **PYHO2-11-DJANGO-TMPL-EVENT-HANDLER-VULN** (django_template_xss): Missed expected vulnerability (xss) in shop/templates/shop/item.html. Total findings produced: 0.

---

## 4. Historical Python & JS/TS Zero-Regression Verification

### 4.1 Python Historical Suites

| Dataset | Exposure | Precision | Recall | F1 | Specificity |
|---|---|---|---|---|---|
| `python-synthetic-v1` (48) | Development | 100.0% (23/23) | 100.0% (23/23) | 100.0% | 100.0% (25/25) |
| `python-heldout-v1` (24) | Exposed Validation | 100.0% (12/12) | 100.0% (12/12) | 100.0% | 100.0% (12/12) |
| `python-official-benchmarks-v1` | Official Benchmark | — | 100.0% (12/12) | — | — |

### 4.2 JavaScript / TypeScript Regression Gate

- **Zero Regressions Verified**: **YES (0 regressions)**
- `synthetic-v4`: P=100.0% (56/56), R=100.0% (56/56), Spec=100.0% (57/57)
- `heldout-v3` (historical blind): P=100.0% (12/12), R=100.0% (12/12), Spec=100.0% (12/12)
- `official-benchmarks-v1` (NodeGoat + Juice Shop): 100.0% (15/15)

---

## 5. Real-World Python Candidate Triage & Phase 10 Re-Scan

### 5.1 Forensic Manual Triage of All 16 Phase 9 Real-World Candidates

Every Phase 9 real-world candidate was manually inspected against its exact pinned snapshot commit:
- **Confirmed vulnerability**: 1 (`gothinkster/django-realworld-example-app` `conduit/settings.py:26` unconditional `DEBUG = True`)
- **Needs manual review**: 1 (`miguelgrinberg/microblog` `app/auth/routes.py:29` `urlsplit(next_page).netloc != ""` blocks external hosts but does not strip backslash payloads like `/\evil.com`)
- **False positive**: 14 (caller-scoped `current_user.profile` favorite/comment actions, Flask tutorial helper-delegated `get_post(id, check_author=True)`, Healthchecks `_allow_redirect()` route allowlist, and OAuth2 `oauthlib`-validated `redirect_uri`)

### 5.2 Phase 10 Re-Scan Across All 12 Pinned Real-World Python Repositories

- **Repositories scanned**: 12 (0 crashes, static AST/template/XML only, never executed repo code)
- **Templates discovered / parsed**: 261 / 261
- **XML parser callsites analyzed**: 0
- **Total unverified candidates (Phase 10)**: 20 (including 4 template candidates and 0 XML/XXE candidates; all marked `unverified_candidate` and never counted as TP/FP)
- **Performance**: Avg 785.5 ms/repo, Peak RSS 511.1 MB, Peak Heap 169.7 MB

---

## 6. Built-In Sample Projects & Dependency Intelligence

### 6.1 Built-In Sample Validation (Production `runScanPipeline`)

| Sample ID | Ecosystem | Type | Files | Findings | Duration |
|---|---|---|---:|---:|---:|
| `js-vulnerable-express-api` | JavaScript / TypeScript (Express) | vulnerable | 7 | 5 | 10 ms |
| `js-secure-express-api` | JavaScript / TypeScript (Express) | secure | 8 | 0 | 7 ms |
| `py-vulnerable-flask-api` | Python (Flask) | vulnerable | 10 | 7 | 54 ms |
| `py-secure-flask-api` | Python (Flask) | secure | 10 | 0 | 64 ms |

- Negative controls (`js-secure-express-api` and `py-secure-flask-api`) clean at 0 findings: **YES**.

### 6.2 Python Dependency Intelligence (Offline Default + Opt-In OSV.dev PyPI)

- **Default offline mode**: `mode=offline`, `attempted=false` (zero network traffic, deterministic local inventory).
- **Opt-in OSV.dev PyPI probe**: `completed=true`, `queriedPackages=3`, `skippedUnresolvedConstraints=1`, `advisoriesFound=18`.
- **Simulated network failure honesty**: `completed=false`, `error="OSV.dev PyPI lookup failed: simulated-network-unreachable"`.

---

## 7. Performance & Reliability Stress Suite

- **Synthetic stress repo**: 127 files (126 templates including 12-level inheritance, circular includes, malformed templates, dynamic template names, and multi-library XML parsers).
- **Result**: Completed in **73 ms** (515.5 MB RSS, 120.9 MB heap), 0 crashes, 125/126 templates parsed, 1 malformed templates isolated cleanly, 3 XML callsites analyzed (1 safe verified, 1 unresolved config).
