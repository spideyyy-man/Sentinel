# Sentinel Security Evaluation Lab Report — phase6-crossfile

- **Run ID**: `20261125-185312-phase6-crossfile`
- **Profile**: `regression`
- **Random Seed**: `20260401`
- **Runtime**: Node v22.23.5 on linux-x64
- **Duration**: 12572 ms (Total scan time: 21290 ms, Peak RSS: 419 MB)
- **Crashes / Timeouts**: 0 / 0

## 1. Controlled Synthetic Corpus Metrics (Verified Ground Truth — Supported Scope Only)

> Methodology: Evaluated across **73 supported fixtures** (2 explicitly unsupported fixtures excluded from FN/FP).

| Metric | Value |
|---|---|
| True Positives (TP) | 39 |
| False Positives (FP) | 0 |
| True Negatives (TN) | 34 |
| False Negatives (FN) | 0 |
| Unsupported Excluded | 2 |
| **Precision** `TP/(TP+FP)` | **100.0% (39/39)** |
| **Recall** `TP/(TP+FN)` | **100.0% (39/39)** |
| **F1 Score** | **100.0%** |
| **Specificity** `TN/(TN+FP)` | 100.0% (34/34) |
| **False Positive Rate** | 0.0% (0/34) |
| **False Negative Rate** | 0.0% (0/39) |

### Synthetic Metrics by Category
| Category | Supported | Unsupported | TP | FP | TN | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---|---|---|
| API & Backend | 16 | 0 | 10 | 0 | 6 | 0 | 100.0% (10/10) | 100.0% (10/10) | 100.0% |
| Auth & Authz | 12 | 0 | 6 | 0 | 6 | 0 | 100.0% (6/6) | 100.0% (6/6) | 100.0% |
| Business & Data | 3 | 0 | 2 | 0 | 1 | 0 | 100.0% (2/2) | 100.0% (2/2) | 100.0% |
| Dependencies & Secrets | 6 | 0 | 3 | 0 | 3 | 0 | 100.0% (3/3) | 100.0% (3/3) | 100.0% |
| Frontend | 13 | 0 | 7 | 0 | 6 | 0 | 100.0% (7/7) | 100.0% (7/7) | 100.0% |
| Injection | 23 | 2 | 11 | 0 | 12 | 0 | 100.0% (11/11) | 100.0% (11/11) | 100.0% |

## 2. Official Known-Vulnerable Benchmark Results

> Methodology: **15** statically detectable supported benchmark cases evaluated (**5** runtime-only / business-logic / unsupported-language cases excluded from FN).

- **Static Supported Benchmark Recall**: **66.7% (10/15)** (TP=10, FN=5, Excluded=5)

| Repository | Commit SHA | Language | Files Analyzed / Discovered | Unique Findings | Duration (ms) | Security Test Artifacts |
|---|---|---|---:|---:|---:|---:|
| OWASP/NodeGoat | `c5cb68a708` | HTML | 86 / 111 | 17 | 4162 | 5 |
| juice-shop/juice-shop | `c9f99228d9` | TypeScript | 800 / 1498 | 73 | 3722 | 120 |
| digininja/DVWA | `502ac150ce` | PHP | 228 / 250 | 8 | 118 | 4 |

### Benchmark Ground-Truth Case Breakdown
| Case ID | Repository | Category | Kind | Classification | Matched Location(s) | Notes |
|---|---|---|---|---|---|---|
| NG-EVAL-01 | OWASP/NodeGoat | Injection | static_detectable | **TP** | app/routes/contributions.js:32, app/routes/contributions.js:33 | Detected 3 matching finding(s): Dynamic Code Execution via `eval()` (app/routes/contributions.js:32). |
| NG-NOSQLI-01 | OWASP/NodeGoat | Injection | static_detectable | **TP** | app/data/user-dao.js:91, app/data/user-dao.js:104 | Detected 2 matching finding(s): NoSQL Injection: Untrusted Input Flows into `.findOne()` Filter (property: userName) (app/data/user-dao.js:91). |
| NG-HASH-01 | OWASP/NodeGoat | Auth & Authz | static_detectable | **UNSUPPORTED** | — | Actual OWASP/NodeGoat@c5cb68a7084e stores passwords in plaintext in app/data/user-dao.js without invoking crypto.createHash("md5"); semantic plaintext-password-storage detection is not implemented in Sentinel V1. |
| NG-CSRF-01 | OWASP/NodeGoat | API & Backend | static_detectable | **TP** | app/routes/index.js:34 | Detected 1 matching finding(s): Missing CSRF Protection on Cookie-Authenticated State-Changing Route(s) (POST /login, POST /signup, POST /profile, POST /contributions) (app/routes/index.js:34). |
| NG-HEADERS-01 | OWASP/NodeGoat | API & Backend | static_detectable | **TP** | server.js:15 | Detected 1 matching finding(s): Missing Express Security Header Middleware (Helmet / CSP / Frame Protection) (server.js:15). |
| NG-REDIRECT-01 | OWASP/NodeGoat | Frontend | static_detectable | **TP** | app/routes/index.js:72 | Detected 1 matching finding(s): Server-Side Open Redirect via `res.redirect()` (app/routes/index.js:72). |
| NG-SSRF-01 | OWASP/NodeGoat | API & Backend | static_detectable | **TP** | app/routes/research.js:16 | Detected 1 matching finding(s): Server-Side Request Forgery (SSRF): Untrusted URL Flows into `needle.get()` (app/routes/research.js:16). |
| NG-IDOR-01 | OWASP/NodeGoat | Auth & Authz | static_detectable | **FN** | — | Missed expected static vulnerability (bola-idor) in app/routes/allocations.js. |
| NG-XSS-TEMPLATE-01 | OWASP/NodeGoat | Frontend | config_deployment | **UNSUPPORTED** | — | Swig template engine autoescape config & .html template XSS analysis is not implemented in Sentinel V1. |
| JS-SQLI-01 | juice-shop/juice-shop | Injection | static_detectable | **FN** | other:data/static/codefixes/chatbotGreedyInjectionChallenge_1.ts:66, other:data/static/codefixes/chatbotGreedyInjectionChallenge_2_correct.ts:67 | Missed in expected target file (routes/login.ts), though 9 finding(s) of this family appeared elsewhere in repo. |
| JS-NOSQLI-01 | juice-shop/juice-shop | Injection | static_detectable | **TP** | routes/showProductReviews.ts:36 | Detected 1 matching finding(s): NoSQL JavaScript Injection via MongoDB `$where` Operator in `.find()` (routes/showProductReviews.ts:36). |
| JS-PATH-01 | juice-shop/juice-shop | API & Backend | static_detectable | **FN** | — | Missed expected static vulnerability (path-traversal) in routes/fileServer.ts. |
| JS-SSRF-01 | juice-shop/juice-shop | API & Backend | static_detectable | **FN** | — | Missed expected static vulnerability (ssrf) in routes/profileImageUrlUpload.ts. |
| JS-HASH-01 | juice-shop/juice-shop | Auth & Authz | static_detectable | **TP** | lib/insecurity.ts:41 | Detected 1 matching finding(s): Weak Cryptographic Hash Algorithm (MD5) (lib/insecurity.ts:41). |
| JS-JWT-01 | juice-shop/juice-shop | Auth & Authz | static_detectable | **TP** | lib/insecurity.ts:56 | Detected 1 matching finding(s): Unverified JWT Payload Trusted via jwt.decode() (lib/insecurity.ts:56). |
| JS-PRIVKEY-01 | juice-shop/juice-shop | Dependencies & Secrets | static_detectable | **TP** | lib/insecurity.ts:21 | Detected 1 matching finding(s): Committed Private Cryptographic Key (lib/insecurity.ts:21). |
| JS-REDIRECT-01 | juice-shop/juice-shop | Frontend | static_detectable | **FN** | — | Missed expected static vulnerability (open-redirect) in routes/redirect.ts. |
| JS-BIZ-01 | juice-shop/juice-shop | Business & Data | business_logic | **UNSUPPORTED** | — | Domain-specific multi-step business logic flaws require runtime/domain oracle and are outside V1 static analysis. |
| JS-RUNTIME-01 | juice-shop/juice-shop | API & Backend | runtime_only | **UNSUPPORTED** | — | Requires live HTTP probing / DAST runtime state. |
| DVWA-PHP-01 | digininja/DVWA | Injection | unsupported | **UNSUPPORTED** | — | DVWA backend lessons are written in PHP; Sentinel V1 AST/taint engines support JavaScript/TypeScript only. |

## 3. Randomly Sampled Real-World GitHub Repositories (Candidates Requiring Review)

> **Important**: Random repositories have **no verified ground truth**. Findings below are **candidates requiring manual triage**—false-positive and false-negative rates are intentionally NOT computed on unverified repositories.

| Repository | Commit SHA | Language | Stars | Size (KB) | Files Analyzed / Discovered | Candidate Findings (C/H/M/L) | Duration (ms) | Security Tests Found |
|---|---|---|---:|---:|---:|---|---:|---:|
| fastify/aws-lambda-fastify | `8297e169ef` | JavaScript | 560 | 405 | 20 / 26 | 1 (0/0/0/1) | 307 | 3 |
| nestjs/passport | `49063f10c0` | TypeScript | 560 | 7668 | 42 / 50 | 0 (0/0/0/0) | 797 | 10 |
| recruit-tech/location-state | `14b24337e8` | TypeScript | 124 | 3612 | 160 / 170 | 9 (0/0/0/9) | 1840 | 1 |
| surveyjs/surveyjs-nextjs | `895840c0f5` | TypeScript | 44 | 1024 | 248 / 281 | 16 (0/2/0/14) | 1372 | 7 |
| fadhlaouir/mern-workshop | `7655dd9be5` | JavaScript | 19 | 56 | 24 / 31 | 3 (0/0/1/2) | 91 | 0 |
| openviess/PyViCare | `5e48411f73` | Python | 171 | 2642 | 184 / 190 | 1 (0/0/1/0) | 498 | 4 |
| ankurdotio/testdog | `33626c3688` | JavaScript | 62 | 110 | 64 / 69 | 3 (0/1/1/1) | 2543 | 5 |
| tokenfunplus/cove | `473519cfd7` | TypeScript | 149 | 6573 | 696 / 766 | 23 (0/18/3/2) | 2785 | 40 |
| 732124645/qiwu-vue-admin | `fb4cf4abbf` | TypeScript | 91 | 6671 | 800 / 2523 | 11 (1/2/5/3) | 2650 | 120 |
| Kayange123/ecommerce-dashboard | `4da54907a0` | TypeScript | 35 | 2070 | 164 / 172 | 0 (0/0/0/0) | 405 | 12 |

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

1. **[Critical] Benchmark Miss: OWASP/NodeGoat — Insecure Direct Object Reference (IDOR) in Allocations Route (NG-IDOR-01)**
   - **Evidence**: Missed expected static vulnerability (bola-idor) in app/routes/allocations.js. (Source: Verified in OWASP/NodeGoat@c5cb68a7084e app/routes/allocations.js:14 reads req.params.userId without verifying against session userId)
   - **Action**: Inspect exact pattern in OWASP/NodeGoat (Verified in OWASP/NodeGoat@c5cb68a7084e app/routes/allocations.js:14 reads req.params.userId without verifying against session userId) and extend Sentinel AST/taint rules without inflating FPs.
2. **[Critical] Benchmark Miss: juice-shop/juice-shop — SQL Injection in Login / Search Routes via Sequelize models.sequelize.query() (JS-SQLI-01)**
   - **Evidence**: Missed in expected target file (routes/login.ts), though 9 finding(s) of this family appeared elsewhere in repo. (Source: OWASP Juice Shop SQL Injection challenges (routes/login.ts, routes/search.ts))
   - **Action**: Inspect exact pattern in juice-shop/juice-shop (OWASP Juice Shop SQL Injection challenges (routes/login.ts, routes/search.ts)) and extend Sentinel AST/taint rules without inflating FPs.
3. **[High] Benchmark Miss: juice-shop/juice-shop — Path Traversal / Null-Byte File Download in keyServer / fileServer (JS-PATH-01)**
   - **Evidence**: Missed expected static vulnerability (path-traversal) in routes/fileServer.ts. (Source: OWASP Juice Shop Poison Null Byte / Access Log / File Server routes)
   - **Action**: Inspect exact pattern in juice-shop/juice-shop (OWASP Juice Shop Poison Null Byte / Access Log / File Server routes) and extend Sentinel AST/taint rules without inflating FPs.
4. **[High] Benchmark Miss: juice-shop/juice-shop — Server-Side Request Forgery (SSRF) in Profile Image URL Upload (JS-SSRF-01)**
   - **Evidence**: Missed expected static vulnerability (ssrf) in routes/profileImageUrlUpload.ts. (Source: OWASP Juice Shop SSRF challenge in routes/profileImageUrlUpload.ts)
   - **Action**: Inspect exact pattern in juice-shop/juice-shop (OWASP Juice Shop SSRF challenge in routes/profileImageUrlUpload.ts) and extend Sentinel AST/taint rules without inflating FPs.
5. **[High] Benchmark Miss: juice-shop/juice-shop — Open Redirect via routes/redirect.ts (JS-REDIRECT-01)**
   - **Evidence**: Missed expected static vulnerability (open-redirect) in routes/redirect.ts. (Source: OWASP Juice Shop Allowlist Bypass Redirect challenge in routes/redirect.ts)
   - **Action**: Inspect exact pattern in juice-shop/juice-shop (OWASP Juice Shop Allowlist Bypass Redirect challenge in routes/redirect.ts) and extend Sentinel AST/taint rules without inflating FPs.
6. **[Medium] Ingestion File Ceiling Truncation on Large Repositories**
   - **Evidence**: 2 repository/repositories hit the 800 analyzable-files limit (juice-shop/juice-shop, 732124645/qiwu-vue-admin).
   - **Action**: Prioritize backend/route/auth/config source files before test/i18n/docs files when approaching the 800-file ingestion ceiling.

## 6. Evidence & Remediation Quality

- Total unique repository findings: **165**
- Findings with usable source file/line/snippet evidence: **163 / 165**
- Findings with actionable remediation guidance: **165 / 165**
