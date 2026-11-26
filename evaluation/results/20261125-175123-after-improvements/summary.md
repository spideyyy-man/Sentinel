# Sentinel Security Evaluation Lab Report — after-improvements

- **Run ID**: `20261125-175123-after-improvements`
- **Profile**: `regression`
- **Random Seed**: `20260401`
- **Runtime**: Node v22.23.5 on linux-x64
- **Duration**: 14737 ms (Total scan time: 25340 ms, Peak RSS: 621 MB)
- **Crashes / Timeouts**: 0 / 0

## 1. Controlled Synthetic Corpus Metrics (Verified Ground Truth — Supported Scope Only)

> Methodology: Evaluated across **59 supported fixtures** (2 explicitly unsupported fixtures excluded from FN/FP).

| Metric | Value |
|---|---|
| True Positives (TP) | 32 |
| False Positives (FP) | 0 |
| True Negatives (TN) | 27 |
| False Negatives (FN) | 0 |
| Unsupported Excluded | 2 |
| **Precision** `TP/(TP+FP)` | **100.0% (32/32)** |
| **Recall** `TP/(TP+FN)` | **100.0% (32/32)** |
| **F1 Score** | **100.0%** |
| **Specificity** `TN/(TN+FP)` | 100.0% (27/27) |
| **False Positive Rate** | 0.0% (0/27) |
| **False Negative Rate** | 0.0% (0/32) |

### Synthetic Metrics by Category
| Category | Supported | Unsupported | TP | FP | TN | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---|---|---|
| API & Backend | 15 | 0 | 9 | 0 | 6 | 0 | 100.0% (9/9) | 100.0% (9/9) | 100.0% |
| Auth & Authz | 9 | 0 | 5 | 0 | 4 | 0 | 100.0% (5/5) | 100.0% (5/5) | 100.0% |
| Business & Data | 3 | 0 | 2 | 0 | 1 | 0 | 100.0% (2/2) | 100.0% (2/2) | 100.0% |
| Dependencies & Secrets | 6 | 0 | 3 | 0 | 3 | 0 | 100.0% (3/3) | 100.0% (3/3) | 100.0% |
| Frontend | 13 | 0 | 7 | 0 | 6 | 0 | 100.0% (7/7) | 100.0% (7/7) | 100.0% |
| Injection | 13 | 2 | 6 | 0 | 7 | 0 | 100.0% (6/6) | 100.0% (6/6) | 100.0% |

## 2. Official Known-Vulnerable Benchmark Results

> Methodology: **15** statically detectable supported benchmark cases evaluated (**5** runtime-only / business-logic / unsupported-language cases excluded from FN).

- **Static Supported Benchmark Recall**: **86.7% (13/15)** (TP=13, FN=2, Excluded=5)

| Repository | Commit SHA | Language | Files Analyzed / Discovered | Unique Findings | Duration (ms) | Security Test Artifacts |
|---|---|---|---:|---:|---:|---:|
| OWASP/NodeGoat | `c5cb68a708` | HTML | 86 / 111 | 15 | 5407 | 5 |
| juice-shop/juice-shop | `c9f99228d9` | TypeScript | 800 / 1498 | 91 | 5006 | 120 |
| digininja/DVWA | `502ac150ce` | PHP | 228 / 250 | 8 | 83 | 4 |

### Benchmark Ground-Truth Case Breakdown
| Case ID | Repository | Category | Kind | Classification | Matched Location(s) | Notes |
|---|---|---|---|---|---|---|
| NG-EVAL-01 | OWASP/NodeGoat | Injection | static_detectable | **TP** | app/routes/contributions.js:32, app/routes/contributions.js:33 | Detected 3 matching finding(s): Dynamic Code Execution via `eval()` (app/routes/contributions.js:32). |
| NG-NOSQLI-01 | OWASP/NodeGoat | Injection | static_detectable | **FN** | — | Missed expected static vulnerability (nosql-injection) in app/data/user-dao.js. |
| NG-HASH-01 | OWASP/NodeGoat | Auth & Authz | static_detectable | **UNSUPPORTED** | — | Actual OWASP/NodeGoat@c5cb68a7084e stores passwords in plaintext in app/data/user-dao.js without invoking crypto.createHash("md5"); semantic plaintext-password-storage detection is not implemented in Sentinel V1. |
| NG-CSRF-01 | OWASP/NodeGoat | API & Backend | static_detectable | **TP** | app/routes/index.js:34 | Detected 1 matching finding(s): Missing CSRF Protection on Cookie-Authenticated State-Changing Route(s) (POST /login, POST /signup, POST /profile, POST /contributions) (app/routes/index.js:34). |
| NG-HEADERS-01 | OWASP/NodeGoat | API & Backend | static_detectable | **TP** | server.js:15 | Detected 1 matching finding(s): Missing Express Security Header Middleware (Helmet / CSP / Frame Protection) (server.js:15). |
| NG-REDIRECT-01 | OWASP/NodeGoat | Frontend | static_detectable | **TP** | app/routes/index.js:72 | Detected 1 matching finding(s): Server-Side Open Redirect via `res.redirect()` (app/routes/index.js:72). |
| NG-SSRF-01 | OWASP/NodeGoat | API & Backend | static_detectable | **TP** | app/routes/research.js:16 | Detected 1 matching finding(s): Server-Side Request Forgery (SSRF): Untrusted URL Flows into `needle.get()` (app/routes/research.js:16). |
| NG-IDOR-01 | OWASP/NodeGoat | Auth & Authz | static_detectable | **FN** | — | Missed expected static vulnerability (bola-idor) in app/routes/allocations.js. |
| NG-XSS-TEMPLATE-01 | OWASP/NodeGoat | Frontend | config_deployment | **UNSUPPORTED** | — | Swig template engine autoescape config & .html template XSS analysis is not implemented in Sentinel V1. |
| JS-SQLI-01 | juice-shop/juice-shop | Injection | static_detectable | **TP** | routes/login.ts:34 | Detected 1 matching finding(s): SQL Injection: Untrusted Input Flows into Database .query() (routes/login.ts:34). |
| JS-NOSQLI-01 | juice-shop/juice-shop | Injection | static_detectable | **TP** | routes/showProductReviews.ts:36 | Detected 1 matching finding(s): NoSQL JavaScript Injection via MongoDB `$where` Operator in `.find()` (routes/showProductReviews.ts:36). |
| JS-PATH-01 | juice-shop/juice-shop | API & Backend | static_detectable | **TP** | routes/fileServer.ts:32 | Detected 1 matching finding(s): Path Traversal: Untrusted Input Flows into Filesystem `sendFile()` (routes/fileServer.ts:32). |
| JS-SSRF-01 | juice-shop/juice-shop | API & Backend | static_detectable | **TP** | routes/profileImageUrlUpload.ts:24 | Detected 1 matching finding(s): Server-Side Request Forgery (SSRF): Untrusted URL Flows into `fetch()` (routes/profileImageUrlUpload.ts:24). |
| JS-HASH-01 | juice-shop/juice-shop | Auth & Authz | static_detectable | **TP** | lib/insecurity.ts:41 | Detected 1 matching finding(s): Weak Cryptographic Hash Algorithm (MD5) (lib/insecurity.ts:41). |
| JS-JWT-01 | juice-shop/juice-shop | Auth & Authz | static_detectable | **TP** | lib/insecurity.ts:56 | Detected 1 matching finding(s): Unverified JWT Payload Trusted via jwt.decode() (lib/insecurity.ts:56). |
| JS-PRIVKEY-01 | juice-shop/juice-shop | Dependencies & Secrets | static_detectable | **TP** | lib/insecurity.ts:21 | Detected 1 matching finding(s): Committed Private Cryptographic Key (lib/insecurity.ts:21). |
| JS-REDIRECT-01 | juice-shop/juice-shop | Frontend | static_detectable | **TP** | routes/redirect.ts:18 | Detected 1 matching finding(s): Server-Side Open Redirect via `res.redirect()` (routes/redirect.ts:18). |
| JS-BIZ-01 | juice-shop/juice-shop | Business & Data | business_logic | **UNSUPPORTED** | — | Domain-specific multi-step business logic flaws require runtime/domain oracle and are outside V1 static analysis. |
| JS-RUNTIME-01 | juice-shop/juice-shop | API & Backend | runtime_only | **UNSUPPORTED** | — | Requires live HTTP probing / DAST runtime state. |
| DVWA-PHP-01 | digininja/DVWA | Injection | unsupported | **UNSUPPORTED** | — | DVWA backend lessons are written in PHP; Sentinel V1 AST/taint engines support JavaScript/TypeScript only. |

## 3. Randomly Sampled Real-World GitHub Repositories (Candidates Requiring Review)

> **Important**: Random repositories have **no verified ground truth**. Findings below are **candidates requiring manual triage**—false-positive and false-negative rates are intentionally NOT computed on unverified repositories.

| Repository | Commit SHA | Language | Stars | Size (KB) | Files Analyzed / Discovered | Candidate Findings (C/H/M/L) | Duration (ms) | Security Tests Found |
|---|---|---|---:|---:|---:|---|---:|---:|
| fastify/aws-lambda-fastify | `8297e169ef` | JavaScript | 560 | 405 | 20 / 26 | 1 (0/0/0/1) | 239 | 3 |
| nestjs/passport | `49063f10c0` | TypeScript | 560 | 7668 | 42 / 50 | 0 (0/0/0/0) | 649 | 10 |
| recruit-tech/location-state | `14b24337e8` | TypeScript | 124 | 3612 | 160 / 170 | 9 (0/0/0/9) | 1817 | 1 |
| surveyjs/surveyjs-nextjs | `895840c0f5` | TypeScript | 44 | 1024 | 248 / 281 | 16 (0/2/0/14) | 1400 | 7 |
| fadhlaouir/mern-workshop | `7655dd9be5` | JavaScript | 19 | 56 | 24 / 31 | 3 (0/0/1/2) | 95 | 0 |
| openviess/PyViCare | `5e48411f73` | Python | 171 | 2642 | 184 / 190 | 1 (0/0/1/0) | 514 | 4 |
| ankurdotio/testdog | `33626c3688` | JavaScript | 62 | 110 | 64 / 69 | 8 (5/1/1/1) | 3018 | 5 |
| tokenfunplus/cove | `473519cfd7` | TypeScript | 149 | 6573 | 696 / 766 | 23 (0/18/3/2) | 3316 | 40 |
| 732124645/qiwu-vue-admin | `fb4cf4abbf` | TypeScript | 91 | 6671 | 800 / 2523 | 12 (2/2/5/3) | 3349 | 120 |
| Kayange123/ecommerce-dashboard | `4da54907a0` | TypeScript | 35 | 2070 | 164 / 172 | 0 (0/0/0/0) | 447 | 12 |

## 4. Independent Security Tool Comparison

| Tool | Availability | Version / Install Requirement |
|---|---|---|
| Semgrep | Unavailable | pip install semgrep (or run via WSL2 on Windows) |
| Gitleaks | Unavailable | winget install Gitleaks.Gitleaks  (or choco install gitleaks) |
| OSV-Scanner | Unavailable | go install github.com/google/osv-scanner/cmd/osv-scanner@latest  (or GitHub Releases .exe) |
| Trivy | Unavailable | winget install AquaSecurity.Trivy  (or scoop install trivy) |
| CodeQL CLI | Unavailable | Download CodeQL bundle from https://github.com/github/codeql-action/releases |
| OWASP ZAP | Unavailable | winget install OWASP.ZAP  (or isolated container) |

## 5. Prioritized Weaknesses & Next Engineering Actions

1. **[Critical] Benchmark Miss: OWASP/NodeGoat — NoSQL Injection via Unsanitized MongoDB findOne() on Login (NG-NOSQLI-01)**
   - **Evidence**: Missed expected static vulnerability (nosql-injection) in app/data/user-dao.js. (Source: OWASP NodeGoat A1 Injection tutorial & app/data/user-dao.js usersCol.findOne({ userName }))
   - **Action**: Inspect exact pattern in OWASP/NodeGoat (OWASP NodeGoat A1 Injection tutorial & app/data/user-dao.js usersCol.findOne({ userName })) and extend Sentinel AST/taint rules without inflating FPs.
2. **[Critical] Benchmark Miss: OWASP/NodeGoat — Insecure Direct Object Reference (IDOR) in Allocations Route (NG-IDOR-01)**
   - **Evidence**: Missed expected static vulnerability (bola-idor) in app/routes/allocations.js. (Source: Verified in OWASP/NodeGoat@c5cb68a7084e app/routes/allocations.js:14 reads req.params.userId without verifying against session userId)
   - **Action**: Inspect exact pattern in OWASP/NodeGoat (Verified in OWASP/NodeGoat@c5cb68a7084e app/routes/allocations.js:14 reads req.params.userId without verifying against session userId) and extend Sentinel AST/taint rules without inflating FPs.
3. **[Medium] Ingestion File Ceiling Truncation on Large Repositories**
   - **Evidence**: 2 repository/repositories hit the 800 analyzable-files limit (juice-shop/juice-shop, 732124645/qiwu-vue-admin).
   - **Action**: Prioritize backend/route/auth/config source files before test/i18n/docs files when approaching the 800-file ingestion ceiling.

## 6. Evidence & Remediation Quality

- Total unique repository findings: **187**
- Findings with usable source file/line/snippet evidence: **185 / 187**
- Findings with actionable remediation guidance: **187 / 187**
