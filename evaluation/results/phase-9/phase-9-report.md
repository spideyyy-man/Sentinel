# Sentinel Phase 9 — Polyglot Security Engine & Python Static Analysis Evaluation Report

## 1. Executive Summary & Run Identity
- **Scanner Version**: `1.4.0-phase9`
- **Engine Source SHA-256**: `b25c9a648f56b584d5780ca357988b4687d819a26839b6dc9743533c9a08bb4f` (27 engine files hashed)
- **Git Commit**: Not available (local workspace without `.git`)
- **Evaluation Timestamp**: 2026-11-27T06:22:50.929Z
- **Environment**: Node v22.23.5 on linux x64 (4 vCPUs, 12 GB RAM)
- **Total Evaluation Wall Time**: 27.32s
- **Metrics Separation Policy**: JavaScript/TypeScript and Python metrics are reported strictly separately throughout this report.

## 2. Multi-Language Adapter Architecture
- Implemented clean adapter boundary in `server/engine/adapters/languageAdapter.ts` separating file discovery, language identification, AST parsing, symbol indexing, module resolution, source/sink modeling, cross-file taint propagation, sanitizer recognition, vulnerability rules, normalization, and per-language `AnalysisCompleteness`.
- Existing JS/TS engine wrapped via `JsTsLanguageAdapter` without modifying JS/TS detection behavior.
- Python engine registered via `PythonLanguageAdapter` (`python-adapter`) producing shared `Finding` records with `language: "python"` and framework attribution.
- Detailed architecture and Phase 10+ PHP adapter blueprint documented in `evaluation/results/phase-9/language-adapter-architecture.md`.

## 3. Genuine Python 3 AST Parser Verification
- Implemented isolated Python 3 stdlib `ast.parse()` JSON bridge (`server/engine/python/pyAstBridge.py` + `server/engine/python/pythonAstParser.ts`) invoked with `python3 -I` (isolated mode: ignores `PYTHONPATH` and user site-packages, never imports or executes target code).
- Supports Python 3.8–3.13 constructs (functions, async/await, classes, decorators, comprehensions, match/case, try/except/finally, context managers, lambdas, destructuring) with exact line/column spans.
- Malformed Python files are isolated per-file and recorded in `parserFailures` without crashing scans.
- Across all 14 scanned Python repositories: **1621/1622** Python files parsed cleanly (1 parse failures, e.g., intentional legacy/invalid syntax fixtures in third-party test suites).

## 4. Python Project Module Graph & Cross-File Taint Verification
- Indexes project packages, `__init__.py` re-export chains, relative and absolute imports, aliases, star imports, class methods, decorators, and Flask/Django/FastAPI route bindings.
- Across the 14 scanned Python repos: **4395** local module imports resolved, **0** unresolved, **13682** functions indexed, **898** routes analyzed, and **154** cross-file taint flows traced.
- Bounded execution (`MAX_CALL_DEPTH=6`, `MAX_CROSS_FILE_FLOWS=400`, `MAX_NODE_VISITS=25000`) prevents combinatorial blowup; budget skips (0) are reported transparently in `AnalysisCompleteness`.

## 5. Flask, Django & FastAPI Framework Coverage

| Framework | Synthetic Precision | Synthetic Recall | Synthetic Specificity | Blind Held-Out Precision | Blind Held-Out Recall | Real-World Repos Scanned |
|---|---|---|---|---|---|---|
| Flask | 100.0% (11/11) | 100.0% (11/11) | 100.0% (13/13) | 100.0% (4/4) | 100.0% (4/4) | 3 repos (147 py files) |
| Django | 100.0% (5/5) | 100.0% (5/5) | 100.0% (5/5) | 100.0% (2/2) | 66.7% (2/3) | 3 repos (937 py files) |
| FastAPI | 100.0% (7/7) | 100.0% (7/7) | 100.0% (7/7) | 100.0% (5/5) | 100.0% (5/5) | 3 repos (221 py files) |
| General Python | N/A (0/0) | N/A (0/0) | N/A (0/0) | N/A (0/0) | N/A (0/0) | 3 repos (197 py files) |

## 6. JavaScript / TypeScript Regression Verification (Before vs After Phase 9)
**Zero JS/TS Regressions Verified**: YES (0 regressions across all 8 frozen JS/TS datasets)

| JS/TS Dataset | Exposure Status | Phase 8 Precision / Recall / Spec | Phase 9 Precision / Recall / Spec | Regressions |
|---|---|---|---|---|
| `synthetic-v1` (52 sup / 2 excl) | development | 100.0% (29/29) / 100.0% (29/29) / 100.0% (23/23) | 100.0% (29/29) / 100.0% (29/29) / 100.0% (23/23) | 0 |
| `synthetic-v2` (73 sup / 2 excl) | development | 100.0% (39/39) / 100.0% (39/39) / 100.0% (34/34) | 100.0% (39/39) / 100.0% (39/39) / 100.0% (34/34) | 0 |
| `synthetic-v3` (96 sup / 2 excl) | development | 100.0% (49/49) / 100.0% (49/49) / 100.0% (47/47) | 100.0% (49/49) / 100.0% (49/49) / 100.0% (47/47) | 0 |
| `synthetic-v4` (113 sup / 2 excl) | development | 100.0% (56/56) / 100.0% (56/56) / 100.0% (57/57) | 100.0% (56/56) / 100.0% (56/56) / 100.0% (57/57) | 0 |
| `heldout-v1` (16) | exposed_validation | 100.0% (8/8) / 100.0% (8/8) / 100.0% (8/8) | 100.0% (8/8) / 100.0% (8/8) / 100.0% (8/8) | 0 |
| `heldout-v2` (32) | exposed_validation | 100.0% (16/16) / 100.0% (16/16) / 100.0% (16/16) | 100.0% (16/16) / 100.0% (16/16) / 100.0% (16/16) | 0 |
| `heldout-v3` (24) | blind_heldout | 100.0% (12/12) / 100.0% (12/12) / 100.0% (12/12) | 100.0% (12/12) / 100.0% (12/12) / 100.0% (12/12) | 0 |
| `official-benchmarks-v1` (OWASP/NodeGoat@c5cb68a7084e, juice-shop/juice-shop@c9f99228d9d5) | official_benchmark | 100.0% (15/15) | 100.0% (15/15) | 0 |

## 7. Python Synthetic Evaluation Results (`python-synthetic-v1`)
- **Cases**: 48 total (23 vulnerable + 25 clean controls), all supported.
- **Metrics**: TP=23, FP=0, TN=25, FN=0
- **Precision**: 100.0% (23/23) | **Recall**: 100.0% (23/23) | **F1**: 100.0% | **Specificity**: 100.0% (25/25)
- **Runtime**: 2543ms total (52.98ms avg/case)

### Per-Rule Family Quality (`python-synthetic-v1`)
| Rule Family | Rule IDs | TP/Pos | TN/Neg | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| `code-execution` | PY-CODE-EXEC | 1/1 | 0/0 | 100.0% | 100.0% | 100.0% |
| `command-injection` | PY-CMD-INJECTION | 2/2 | 0/0 | 100.0% | 100.0% | 100.0% |
| `cors-wildcard-creds` | PY-INSECURE-CONFIG | 1/1 | 0/0 | 100.0% | 100.0% | 100.0% |
| `django-hardened-settings` |  | 0/0 | 1/1 | N/A | N/A | N/A |
| `django-html-escape` |  | 0/0 | 1/1 | N/A | N/A | N/A |
| `django-orm-filter` |  | 0/0 | 1/1 | N/A | N/A | N/A |
| `django-owner-scoped` |  | 0/0 | 1/1 | N/A | N/A | N/A |
| `django-redirect-validated` |  | 0/0 | 1/1 | N/A | N/A | N/A |
| `fastapi-admin-guard` |  | 0/0 | 1/1 | N/A | N/A | N/A |
| `fastapi-allowlist-guard` |  | 0/0 | 1/1 | N/A | N/A | N/A |
| `fastapi-cors-explicit` |  | 0/0 | 1/1 | N/A | N/A | N/A |
| `fastapi-html-escaped` |  | 0/0 | 1/1 | N/A | N/A | N/A |
| `fastapi-sqlalchemy-bindparams` |  | 0/0 | 1/1 | N/A | N/A | N/A |
| `fastapi-ssrf-allowlist` |  | 0/0 | 1/1 | N/A | N/A | N/A |
| `fastapi-yaml-safe-load` |  | 0/0 | 1/1 | N/A | N/A | N/A |
| `file-upload` | PY-FILE-UPLOAD | 1/1 | 0/0 | 100.0% | 100.0% | 100.0% |
| `flask-fixed-host` |  | 0/0 | 1/1 | N/A | N/A | N/A |
| `flask-json-loads` |  | 0/0 | 1/1 | N/A | N/A | N/A |
| `flask-literal-eval` |  | 0/0 | 1/1 | N/A | N/A | N/A |
| `flask-owner-verified` |  | 0/0 | 1/1 | N/A | N/A | N/A |
| `flask-path-resolve-confined` |  | 0/0 | 1/1 | N/A | N/A | N/A |
| `flask-pymongo-coerced` |  | 0/0 | 1/1 | N/A | N/A | N/A |
| `flask-render-template-safe` |  | 0/0 | 1/1 | N/A | N/A | N/A |
| `flask-safe-arg-list` |  | 0/0 | 1/1 | N/A | N/A | N/A |
| `flask-secure-filename` |  | 0/0 | 1/1 | N/A | N/A | N/A |
| `flask-send-from-directory` |  | 0/0 | 1/1 | N/A | N/A | N/A |
| `flask-sqlite-parameterized` |  | 0/0 | 1/1 | N/A | N/A | N/A |
| `idor-bola` | PY-IDOR-BOLA | 3/3 | 0/0 | 100.0% | 100.0% | 100.0% |
| `insecure-config-debug` | PY-INSECURE-CONFIG | 1/1 | 0/0 | 100.0% | 100.0% | 100.0% |
| `nosql-injection` | PY-NOSQL-INJECTION | 1/1 | 0/0 | 100.0% | 100.0% | 100.0% |
| `open-redirect` | PY-OPEN-REDIRECT | 1/1 | 0/0 | 100.0% | 100.0% | 100.0% |
| `path-traversal` | PY-PATH-TRAVERSAL | 2/2 | 0/0 | 100.0% | 100.0% | 100.0% |
| `public-catalog-control` |  | 0/0 | 1/1 | N/A | N/A | N/A |
| `sql-injection` | PY-SQL-INJECTION | 3/3 | 0/0 | 100.0% | 100.0% | 100.0% |
| `ssrf` | PY-SSRF | 2/2 | 0/0 | 100.0% | 100.0% | 100.0% |
| `ssti` | PY-SSTI | 1/1 | 0/0 | 100.0% | 100.0% | 100.0% |
| `syntax-error-isolation` |  | 0/0 | 1/1 | N/A | N/A | N/A |
| `unsafe-deserialization` | PY-UNSAFE-DESER | 2/2 | 0/0 | 100.0% | 100.0% | 100.0% |
| `xss` | PY-XSS | 2/2 | 0/0 | 100.0% | 100.0% | 100.0% |

## 8. Python Official Benchmarks (`python-official-benchmarks-v1`)
- **Pinned Repositories**: adeyosemanputra/pygoat@2aa4cc14f251, we45/Vulnerable-Flask-App@b6a4f97afd46
- **Manifest SHA-256**: `803d46d285b3c77b27791135ac0aadf1946987fb81364fb8d4f6bd87af6d2f21`
- **Pre-Fix Baseline (SHA `e49861928759af24`)**: **66.7% (8/12)** (missed `PYGOAT-SQLI-01`, `PYGOAT-DESER-01`, `VFA-SSTI-01`, `VFA-YAML-01`)
- **Post-Fix Supported Recall**: **100.0% (12/12)** (12/12 supported static cases detected; 4 unsupported/business-logic cases honestly excluded)

| Case ID | Repository | Category | Support | Status | Evidence / Outcome |
|---|---|---|---|---|---|
| `PYGOAT-CMDI-01` | adeyosemanputra/pygoat | Command Injection | supported | **TP** | Detected 1 matching finding(s): OS Command Injection via subprocess.Popen() (dockerized_labs/command_injection_lab/app.py:29). |
| `PYGOAT-EVAL-01` | adeyosemanputra/pygoat | Code Execution | supported | **TP** | Detected 1 matching finding(s): Dynamic Python Code Execution via eval() (dockerized_labs/command_injection_lab/app.py:49). |
| `PYGOAT-SQLI-01` | adeyosemanputra/pygoat | SQL Injection | supported | **TP** | Detected 1 matching finding(s): SQL Injection via dynamic query in c.execute() (dockerized_labs/sql_injection_lab/app.py:57). |
| `PYGOAT-PATH-01` | adeyosemanputra/pygoat | Path Traversal | supported | **TP** | Detected 1 matching finding(s): Path Traversal in filesystem sink open() (dockerized_labs/ssrf_lab/app.py:22). |
| `PYGOAT-SSRF-01` | adeyosemanputra/pygoat | SSRF | supported | **TP** | Detected 1 matching finding(s): Server-Side Request Forgery (SSRF) via requests.get() (dockerized_labs/ssrf_lab/app.py:37). |
| `PYGOAT-DESER-01` | adeyosemanputra/pygoat | Unsafe Deserialization | supported | **TP** | Detected 1 matching finding(s): Unsafe Deserialization via pickle.loads() (dockerized_labs/insec_des_lab/main.py:40). |
| `PYGOAT-DJANGO-DEBUG-01` | adeyosemanputra/pygoat | Insecure Configuration | supported | **TP** | Detected 1 matching finding(s): Hardcoded DEBUG = True in Python Application Settings (pygoat/settings.py:28). |
| `PYGOAT-FLASK-DEBUG-01` | adeyosemanputra/pygoat | Insecure Configuration | supported | **TP** | Detected 1 matching finding(s): Flask Application Started with debug=True (Interactive Werkzeug Debugger) (dockerized_labs/command_injection_lab/app.py:60). |
| `PYGOAT-XSS-TEMPLATE-01` | adeyosemanputra/pygoat | XSS | unsupported | **UNSUPPORTED** | Python view passes query to render_template("lab1.html", query=q); the unsafe unescaping occurs inside the Jinja2 .html template file, which is outside Phase 9 Python AST analysis. |
| `PYGOAT-XXE-01` | adeyosemanputra/pygoat | XXE | unsupported | **UNSUPPORTED** | XXE parser configuration rules are outside the Phase 9 Python vulnerability matrix (Rules A–L + IDOR/BOLA). |
| `PYGOAT-COOKIE-AUTH-01` | adeyosemanputra/pygoat | Auth & Authz | unsupported | **UNSUPPORTED** | Trusting a raw client cookie value ("admin" == "1") as an authorization decision is a semantic business-logic flaw outside static taint / object-level BOLA rules. |
| `VFA-SSTI-01` | we45/Vulnerable-Flask-App | SSTI | supported | **TP** | Detected 1 matching finding(s): Server-Side Template Injection (SSTI) via render_template_string() (app/app.py:114). |
| `VFA-SQLI-01` | we45/Vulnerable-Flask-App | SQL Injection | supported | **TP** | Detected 1 matching finding(s): SQL Injection via dynamic query in db.engine.execute() (app/app.py:265). |
| `VFA-YAML-01` | we45/Vulnerable-Flask-App | Unsafe Deserialization | supported | **TP** | Detected 1 matching finding(s): Unsafe YAML Deserialization via yaml.load() without SafeLoader (app/app.py:329). |
| `VFA-IDOR-01` | we45/Vulnerable-Flask-App | IDOR / BOLA | supported | **TP** | Detected 1 matching finding(s): Broken Object-Level Authorization (IDOR) in Flask route /get/<cust_id> (app/app.py:222). |
| `VFA-XXE-DOCX-01` | we45/Vulnerable-Flask-App | XXE | unsupported | **UNSUPPORTED** | Library-internal XML external entity parsing inside python-docx Document() is outside Phase 9 static Python rules. |

## 9. Blind Held-Out Python Generalisation Results (`python-heldout-v1`)
- **Governance**: Frozen with SHA-256 `c99768a6751e476ea81254a9c4389e754d15d40da856f6438bb8e263a783e804` **before** first evaluation; **zero tuning** performed on held-out cases (Rule 7 fixes targeted only the 4 official benchmark constructs above and left the single blind held-out miss `PYHO-03-SQLI-DJANGO-FORMAT-VULN` untouched).
- **Metrics**: TP=11, FP=0, TN=12, FN=1
- **Precision**: 100.0% (11/11) | **Recall**: 91.7% (11/12) | **F1**: 95.7% | **Specificity**: 100.0% (12/12)
- **Runtime**: 1270ms total (52.92ms avg/case)

| Case ID | Category | Expected | Classification | Time | Notes |
|---|---|---|---|---|---|
| `PYHO-01-CMDI-FLASK-REEXPORT-VULN` | Command Injection | vulnerable | **TP** | 48ms | Detected expected vulnerability (OS Command Injection via subprocess.Popen() at media/converter.py:4). |
| `PYHO-02-CMDI-FLASK-SAFE-CLEAN` | Command Injection | clean | **TN** | 47ms | Clean control produced zero false positives for the tested vulnerability class. |
| `PYHO-03-SQLI-DJANGO-FORMAT-VULN` | SQL Injection | vulnerable | **FN** | 48ms | Missed expected vulnerability (sql-injection) in analytics/queries.py. Total findings produced: 0. |
| `PYHO-04-SQLI-DJANGO-PARAM-CLEAN` | SQL Injection | clean | **TN** | 66ms | Clean control produced zero false positives for the tested vulnerability class. |
| `PYHO-05-SSRF-FASTAPI-URLLIB-VULN` | SSRF | vulnerable | **TP** | 55ms | Detected expected vulnerability (Server-Side Request Forgery (SSRF) via urllib.request.urlopen() at services/feeds.py:4). |
| `PYHO-06-SSRF-FASTAPI-GUARD-CLEAN` | SSRF | clean | **TN** | 48ms | Clean control produced zero false positives for the tested vulnerability class. |
| `PYHO-07-PATH-FASTAPI-FILERESPONSE-VULN` | Path Traversal | vulnerable | **TP** | 53ms | Detected expected vulnerability (Path Traversal in filesystem sink FileResponse() at routers/assets.py:10). |
| `PYHO-08-PATH-FASTAPI-BASENAME-CLEAN` | Path Traversal | clean | **TN** | 53ms | Clean control produced zero false positives for the tested vulnerability class. |
| `PYHO-09-SSTI-JINJA2-CROSSFILE-VULN` | SSTI | vulnerable | **TP** | 50ms | Detected expected vulnerability (Server-Side Template Injection (SSTI) via Template() at mailer/renderer.py:4). |
| `PYHO-10-SSTI-JINJA2-STATIC-CLEAN` | SSTI | clean | **TN** | 46ms | Clean control produced zero false positives for the tested vulnerability class. |
| `PYHO-11-DESER-DJANGO-YAML-VULN` | Unsafe Deserialization | vulnerable | **TP** | 55ms | Detected expected vulnerability (Unsafe YAML Deserialization via yaml.load() without SafeLoader at workflows/parser.py:4). |
| `PYHO-12-DESER-DJANGO-YAML-CLEAN` | Unsafe Deserialization | clean | **TN** | 55ms | Clean control produced zero false positives for the tested vulnerability class. |
| `PYHO-13-EXEC-FASTAPI-VULN` | Dynamic Code Execution | vulnerable | **TP** | 64ms | Detected expected vulnerability (Dynamic Python Code Execution via exec() at rules/runner.py:2). |
| `PYHO-14-EXEC-CONST-CLEAN` | Dynamic Code Execution | clean | **TN** | 58ms | Clean control produced zero false positives for the tested vulnerability class. |
| `PYHO-15-REDIRECT-FLASK-CROSSFILE-VULN` | Open Redirect | vulnerable | **TP** | 59ms | Detected expected vulnerability (Unvalidated Open Redirect via redirect() at auth/nav.py:4). |
| `PYHO-16-REDIRECT-FLASK-SAFE-CLEAN` | Open Redirect | clean | **TN** | 62ms | Clean control produced zero false positives for the tested vulnerability class. |
| `PYHO-17-NOSQLI-FASTAPI-WHERE-VULN` | NoSQL Injection | vulnerable | **TP** | 51ms | Detected expected vulnerability (NoSQL Operator Injection in MongoDB find() at mongo_api.py:9). |
| `PYHO-18-NOSQLI-FASTAPI-SAFE-CLEAN` | NoSQL Injection | clean | **TN** | 52ms | Clean control produced zero false positives for the tested vulnerability class. |
| `PYHO-19-IDOR-DJANGO-BILLING-VULN` | IDOR / BOLA | vulnerable | **TP** | 49ms | Detected expected vulnerability (Broken Object-Level Authorization (IDOR) in Django route statements/<int:statement_id>/ at billing/views.py:6). |
| `PYHO-20-IDOR-DJANGO-TENANT-CLEAN` | IDOR / BOLA | clean | **TN** | 53ms | Clean control produced zero false positives for the tested vulnerability class. |
| `PYHO-21-IDOR-FASTAPI-DELETE-VULN` | IDOR / BOLA | vulnerable | **TP** | 48ms | Detected expected vulnerability (Broken Object-Level Authorization (IDOR) in FastAPI route /v1/tickets/{ticket_id} at api/tickets.py:8). |
| `PYHO-22-IDOR-FASTAPI-OWNER-CLEAN` | IDOR / BOLA | clean | **TN** | 50ms | Clean control produced zero false positives for the tested vulnerability class. |
| `PYHO-23-XSS-FLASK-MARKUP-VULN` | XSS | vulnerable | **TP** | 47ms | Detected expected vulnerability (Cross-Site Scripting (XSS) via unescaped Markup() at comments.py:9). |
| `PYHO-24-XSS-FLASK-ESCAPE-CLEAN` | XSS | clean | **TN** | 53ms | Clean control produced zero false positives for the tested vulnerability class. |

## 10. Real-World Pinned Python Repositories (12 Repos — Static Only, Candidates Unverified)
> All real-world repository findings below are **unverified static candidates** requiring manual triage. No repository code was executed and no dependencies were installed.

| Repository | Commit SHA | Ecosystem | Detected Frameworks | Py Parsed | Modules Res/Unres | Routes | Cross-File Flows | Candidate Findings | Deps Inventoried | Scan Time |
|---|---|---|---|---|---|---|---|---|---|---|
| `gothinkster/flask-realworld-example-app` | `4b95fb2227` | Flask | Flask | 30/30 (fail=0) | 76/0 | 19 | 0 | 5 | 45 | 142ms |
| `miguelgrinberg/microblog` | `a975ef6486` | Flask | Flask | 34/34 (fail=0) | 73/0 | 26 | 2 | 1 | 54 | 151ms |
| `pallets/flask` | `49943b5a94` | Flask | Flask | 83/83 (fail=0) | 254/0 | 298 | 2 | 2 | 93 | 722ms |
| `gothinkster/django-realworld-example-app` | `29c9d42831` | Django | Django, Django REST Framework | 44/44 (fail=0) | 46/0 | 20 | 0 | 5 | 6 | 119ms |
| `healthchecks/healthchecks` | `c1039ad233` | Django | Django | 552/552 (fail=0) | 881/0 | 193 | 89 | 2 | 25 | 2229ms |
| `django-oauth/django-oauth-toolkit` | `285ba9c383` | Django | Django, Django REST Framework | 341/341 (fail=0) | 1003/0 | 46 | 20 | 1 | 62 | 3377ms |
| `fastapi/full-stack-fastapi-template` | `f8c6c147b1` | FastAPI | FastAPI | 42/43 (fail=1) | 126/0 | 23 | 25 | 0 | 80 | 752ms |
| `nsidnev/fastapi-realworld-example-app` | `029eb7781c` | FastAPI | FastAPI | 95/95 (fail=0) | 248/0 | 20 | 6 | 0 | 99 | 217ms |
| `Kludex/starlette` | `63d868e1b8` | FastAPI | Starlette | 84/84 (fail=0) | 729/0 | 0 | 0 | 0 | 88 | 1260ms |
| `psf/requests` | `3c7baaa05a` | General Python | General Python | 37/37 (fail=0) | 270/0 | 0 | 6 | 0 | 13 | 528ms |
| `encode/httpx` | `e347fb5e93` | General Python | General Python | 60/60 (fail=0) | 227/0 | 0 | 0 | 0 | 27 | 757ms |
| `openviess/PyViCare` | `5e48411f73` | General Python | General Python | 100/100 (fail=0) | 398/0 | 0 | 0 | 0 | 38 | 823ms |

### Historical Before/After Contrast: `openviess/PyViCare@5e48411f736c`
- **Phase 8**: Reported Python as unsupported (0 Python files AST-parsed, 0 Python findings).
- **Phase 9**: Parsed **100** Python files, resolved **398** local imports, indexed **2130** functions, inventoried **38** PyPI dependencies, and produced **0** candidate findings in **823ms**.

## 11. Performance & Resource Footprint
- **JS/TS `synthetic-v4` (115 cases)**: 337ms
- **Python `python-synthetic-v1` (48 cases)**: 2543ms (52.98ms/case)
- **Python `python-heldout-v1` (24 cases)**: 1270ms (52.92ms/case)
- **12 Real-World Python Repos**: 11077ms total (923.1ms avg/repo)
- **Peak Memory**: RSS 492.3 MB | Heap Used 161.9 MB

## 12. Remaining Limitations & Recommended Phase 10 Priorities
See `evaluation/results/phase-9/python-known-limitations.md` for full details. Top Phase 10 priorities:
1. Jinja2 / Django HTML template AST analysis (`|safe`, `autoescape off`, inline script interpolation).
2. Python XXE rule family (`xml.etree.ElementTree`, `lxml.etree`, `defusedxml` sanitizer recognition).
3. Deeper Flask/Django/FastAPI real-world noise reduction and calibration from triaging real-world candidate findings.
4. PHP Security Language Adapter implementation following the documented `SecurityLanguageAdapter` blueprint.
