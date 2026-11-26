# Sentinel Security Evaluation Lab Report — baseline-clean

- **Run ID**: `20261125-172755-baseline-clean`
- **Profile**: `quick`
- **Random Seed**: `20260401`
- **Runtime**: Node v22.23.5 on linux-x64
- **Duration**: 17316 ms (Total scan time: 25155 ms, Peak RSS: 588 MB)
- **Crashes / Timeouts**: 0 / 0

## 1. Controlled Synthetic Corpus Metrics (Verified Ground Truth — Supported Scope Only)

> Methodology: Evaluated across **52 supported fixtures** (2 explicitly unsupported fixtures excluded from FN/FP).

| Metric | Value |
|---|---|
| True Positives (TP) | 27 |
| False Positives (FP) | 0 |
| True Negatives (TN) | 23 |
| False Negatives (FN) | 2 |
| Unsupported Excluded | 2 |
| **Precision** `TP/(TP+FP)` | **100.0% (27/27)** |
| **Recall** `TP/(TP+FN)` | **93.1% (27/29)** |
| **F1 Score** | **96.4%** |
| **Specificity** `TN/(TN+FP)` | 100.0% (23/23) |
| **False Positive Rate** | 0.0% (0/23) |
| **False Negative Rate** | 6.9% (2/29) |

### Synthetic Metrics by Category
| Category | Supported | Unsupported | TP | FP | TN | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---|---|---|
| API & Backend | 14 | 0 | 8 | 0 | 6 | 0 | 100.0% (8/8) | 100.0% (8/8) | 100.0% |
| Auth & Authz | 8 | 0 | 4 | 0 | 4 | 0 | 100.0% (4/4) | 100.0% (4/4) | 100.0% |
| Business & Data | 3 | 0 | 1 | 0 | 1 | 1 | 100.0% (1/1) | 50.0% (1/2) | 66.7% |
| Dependencies & Secrets | 5 | 0 | 3 | 0 | 2 | 0 | 100.0% (3/3) | 100.0% (3/3) | 100.0% |
| Frontend | 10 | 0 | 5 | 0 | 4 | 1 | 100.0% (5/5) | 83.3% (5/6) | 90.9% |
| Injection | 12 | 2 | 6 | 0 | 6 | 0 | 100.0% (6/6) | 100.0% (6/6) | 100.0% |

## 2. Official Known-Vulnerable Benchmark Results

> Methodology: **15** statically detectable supported benchmark cases evaluated (**5** runtime-only / business-logic / unsupported-language cases excluded from FN).

- **Static Supported Benchmark Recall**: **20.0% (3/15)** (TP=3, FN=12, Excluded=5)

| Repository | Commit SHA | Language | Files Analyzed / Discovered | Unique Findings | Duration (ms) | Security Test Artifacts |
|---|---|---|---:|---:|---:|---:|
| OWASP/NodeGoat | `c5cb68a708` | HTML | 86 / 111 | 15 | 3232 | 5 |
| juice-shop/juice-shop | `c9f99228d9` | TypeScript | 800 / 1498 | 60 | 2810 | 120 |
| digininja/DVWA | `502ac150ce` | PHP | 228 / 250 | 8 | 108 | 4 |

### Benchmark Ground-Truth Case Breakdown
| Case ID | Repository | Category | Kind | Classification | Matched Location(s) | Notes |
|---|---|---|---|---|---|---|
| NG-EVAL-01 | OWASP/NodeGoat | Injection | static_detectable | **TP** | app/routes/contributions.js:32, app/routes/contributions.js:33 | Detected 3 matching finding(s): Dynamic Code Execution via `eval()` (app/routes/contributions.js:32). |
| NG-NOSQLI-01 | OWASP/NodeGoat | Injection | static_detectable | **FN** | — | Missed expected static vulnerability (nosql-injection) in app/data/user-dao.js. |
| NG-HASH-01 | OWASP/NodeGoat | Auth & Authz | static_detectable | **UNSUPPORTED** | — | Actual OWASP/NodeGoat@c5cb68a7084e stores passwords in plaintext in app/data/user-dao.js without invoking crypto.createHash("md5"); semantic plaintext-password-storage detection is not implemented in Sentinel V1. |
| NG-CSRF-01 | OWASP/NodeGoat | API & Backend | static_detectable | **TP** | app/routes/index.js:34 | Detected 1 matching finding(s): Missing CSRF Protection on Cookie-Authenticated State-Changing Route(s) (POST /login, POST /signup, POST /profile, POST /contributions) (app/routes/index.js:34). |
| NG-HEADERS-01 | OWASP/NodeGoat | API & Backend | static_detectable | **TP** | server.js:15 | Detected 1 matching finding(s): Missing Express Security Header Middleware (Helmet / CSP / Frame Protection) (server.js:15). |
| NG-REDIRECT-01 | OWASP/NodeGoat | Frontend | static_detectable | **FN** | — | Missed expected static vulnerability (open-redirect) in app/routes/index.js. |
| NG-SSRF-01 | OWASP/NodeGoat | API & Backend | static_detectable | **FN** | — | Missed expected static vulnerability (ssrf) in app/routes/research.js. |
| NG-IDOR-01 | OWASP/NodeGoat | Auth & Authz | static_detectable | **FN** | — | Missed expected static vulnerability (bola-idor) in app/routes/allocations.js. |
| NG-XSS-TEMPLATE-01 | OWASP/NodeGoat | Frontend | config_deployment | **UNSUPPORTED** | — | Swig template engine autoescape config & .html template XSS analysis is not implemented in Sentinel V1. |
| JS-SQLI-01 | juice-shop/juice-shop | Injection | static_detectable | **FN** | other:data/static/codefixes/chatbotGreedyInjectionChallenge_1.ts:66, other:data/static/codefixes/chatbotGreedyInjectionChallenge_2_correct.ts:67 | Missed in expected target file (routes/login.ts), though 11 finding(s) of this family appeared elsewhere in repo. |
| JS-NOSQLI-01 | juice-shop/juice-shop | Injection | static_detectable | **FN** | other:data/static/codefixes/chatbotGreedyInjectionChallenge_1.ts:66, other:data/static/codefixes/chatbotGreedyInjectionChallenge_2_correct.ts:67 | Missed in expected target file (routes/showProductReviews.ts), though 7 finding(s) of this family appeared elsewhere in repo. |
| JS-PATH-01 | juice-shop/juice-shop | API & Backend | static_detectable | **FN** | — | Missed expected static vulnerability (path-traversal) in routes/fileServer.ts. |
| JS-SSRF-01 | juice-shop/juice-shop | API & Backend | static_detectable | **FN** | — | Missed expected static vulnerability (ssrf) in routes/profileImageUrlUpload.ts. |
| JS-HASH-01 | juice-shop/juice-shop | Auth & Authz | static_detectable | **FN** | — | Missed expected static vulnerability (weak-password-hash) in lib/insecurity.ts. |
| JS-JWT-01 | juice-shop/juice-shop | Auth & Authz | static_detectable | **FN** | — | Missed expected static vulnerability (weak-jwt-verification) in lib/insecurity.ts. |
| JS-PRIVKEY-01 | juice-shop/juice-shop | Dependencies & Secrets | static_detectable | **FN** | — | Missed expected static vulnerability (secret-sec-private-key, secret-sec-jwt-literal) in lib/insecurity.ts. |
| JS-REDIRECT-01 | juice-shop/juice-shop | Frontend | static_detectable | **FN** | — | Missed expected static vulnerability (open-redirect) in routes/redirect.ts. |
| JS-BIZ-01 | juice-shop/juice-shop | Business & Data | business_logic | **UNSUPPORTED** | — | Domain-specific multi-step business logic flaws require runtime/domain oracle and are outside V1 static analysis. |
| JS-RUNTIME-01 | juice-shop/juice-shop | API & Backend | runtime_only | **UNSUPPORTED** | — | Requires live HTTP probing / DAST runtime state. |
| DVWA-PHP-01 | digininja/DVWA | Injection | unsupported | **UNSUPPORTED** | — | DVWA backend lessons are written in PHP; Sentinel V1 AST/taint engines support JavaScript/TypeScript only. |

## 3. Randomly Sampled Real-World GitHub Repositories (Candidates Requiring Review)

> **Important**: Random repositories have **no verified ground truth**. Findings below are **candidates requiring manual triage**—false-positive and false-negative rates are intentionally NOT computed on unverified repositories.

| Repository | Commit SHA | Language | Stars | Size (KB) | Files Analyzed / Discovered | Candidate Findings (C/H/M/L) | Duration (ms) | Security Tests Found |
|---|---|---|---:|---:|---:|---|---:|---:|
| fastify/aws-lambda-fastify | `8297e169ef` | JavaScript | 560 | 405 | 20 / 26 | 1 (0/0/0/1) | 310 | 3 |
| nestjs/passport | `49063f10c0` | TypeScript | 560 | 7668 | 42 / 50 | 0 (0/0/0/0) | 747 | 10 |
| recruit-tech/location-state | `14b24337e8` | TypeScript | 124 | 3612 | 160 / 170 | 9 (0/0/0/9) | 2123 | 1 |
| surveyjs/surveyjs-nextjs | `895840c0f5` | TypeScript | 44 | 1024 | 248 / 281 | 16 (0/2/0/14) | 1632 | 7 |
| fadhlaouir/mern-workshop | `7655dd9be5` | JavaScript | 19 | 56 | 24 / 31 | 3 (0/0/1/2) | 99 | 0 |
| openviess/PyViCare | `5e48411f73` | Python | 171 | 2642 | 184 / 190 | 1 (0/0/1/0) | 578 | 4 |
| ankurdotio/testdog | `33626c3688` | JavaScript | 62 | 110 | 64 / 69 | 8 (5/1/1/1) | 3107 | 5 |
| tokenfunplus/cove | `473519cfd7` | TypeScript | 149 | 6573 | 696 / 766 | 23 (0/18/3/2) | 3917 | 40 |
| 732124645/qiwu-vue-admin | `fb4cf4abbf` | TypeScript | 91 | 6671 | 800 / 2523 | 7 (2/4/0/1) | 6050 | 120 |
| Kayange123/ecommerce-dashboard | `4da54907a0` | TypeScript | 35 | 2070 | 164 / 172 | 0 (0/0/0/0) | 442 | 12 |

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
3. **[Critical] Benchmark Miss: juice-shop/juice-shop — SQL Injection in Login / Search Routes via Sequelize models.sequelize.query() (JS-SQLI-01)**
   - **Evidence**: Missed in expected target file (routes/login.ts), though 11 finding(s) of this family appeared elsewhere in repo. (Source: OWASP Juice Shop SQL Injection challenges (routes/login.ts, routes/search.ts))
   - **Action**: Inspect exact pattern in juice-shop/juice-shop (OWASP Juice Shop SQL Injection challenges (routes/login.ts, routes/search.ts)) and extend Sentinel AST/taint rules without inflating FPs.
4. **[Critical] Benchmark Miss: juice-shop/juice-shop — NoSQL Injection in Reviews / Orders Routes (JS-NOSQLI-01)**
   - **Evidence**: Missed in expected target file (routes/showProductReviews.ts), though 7 finding(s) of this family appeared elsewhere in repo. (Source: OWASP Juice Shop NoSQL Injection challenges (routes/showProductReviews.ts, routes/updateProductReviews.ts))
   - **Action**: Inspect exact pattern in juice-shop/juice-shop (OWASP Juice Shop NoSQL Injection challenges (routes/showProductReviews.ts, routes/updateProductReviews.ts)) and extend Sentinel AST/taint rules without inflating FPs.
5. **[Critical] Benchmark Miss: juice-shop/juice-shop — Weak MD5 Password Hashing in lib/insecurity.ts (JS-HASH-01)**
   - **Evidence**: Missed expected static vulnerability (weak-password-hash) in lib/insecurity.ts. (Source: OWASP Juice Shop lib/insecurity.ts hash() uses crypto.createHash("md5"))
   - **Action**: Inspect exact pattern in juice-shop/juice-shop (OWASP Juice Shop lib/insecurity.ts hash() uses crypto.createHash("md5")) and extend Sentinel AST/taint rules without inflating FPs.
6. **[Critical] Benchmark Miss: juice-shop/juice-shop — JWT Weak Verification / Unsigned Token Handling in lib/insecurity.ts (JS-JWT-01)**
   - **Evidence**: Missed expected static vulnerability (weak-jwt-verification) in lib/insecurity.ts. (Source: Verified in juice-shop/juice-shop@c9f99228d9d5 lib/insecurity.ts:52,55,56 (jws.decode(token) & jws.verify(token, publicKey) without algorithm pinning))
   - **Action**: Inspect exact pattern in juice-shop/juice-shop (Verified in juice-shop/juice-shop@c9f99228d9d5 lib/insecurity.ts:52,55,56 (jws.decode(token) & jws.verify(token, publicKey) without algorithm pinning)) and extend Sentinel AST/taint rules without inflating FPs.
7. **[High] Frontend / Reflected XSS (FE-XSS-04-REFLECTED-SERVER-UNSUPPORTED)**
   - **Evidence**: Missed expected vulnerability (reflected-xss, dom-xss) in server/routes/echo.ts. Total findings produced: 0.
   - **Action**: Add or strengthen AST/taint sink coverage for Reflected XSS and keep FE-XSS-04-REFLECTED-SERVER-UNSUPPORTED as a permanent regression guard.
8. **[High] Business & Data / Excessive Data Access (BIZ-DATA-01-VULN)**
   - **Evidence**: Missed expected vulnerability (excessive-api-data) in server/routes/usersList.ts. Total findings produced: 0.
   - **Action**: Add or strengthen AST/taint sink coverage for Excessive Data Access and keep BIZ-DATA-01-VULN as a permanent regression guard.
9. **[High] Benchmark Miss: OWASP/NodeGoat — Unvalidated Open Redirect via res.redirect(req.query.url) (NG-REDIRECT-01)**
   - **Evidence**: Missed expected static vulnerability (open-redirect) in app/routes/index.js. (Source: Verified in OWASP/NodeGoat@c5cb68a7084e app/routes/index.js:72 return res.redirect(req.query.url))
   - **Action**: Inspect exact pattern in OWASP/NodeGoat (Verified in OWASP/NodeGoat@c5cb68a7084e app/routes/index.js:72 return res.redirect(req.query.url)) and extend Sentinel AST/taint rules without inflating FPs.
10. **[High] Benchmark Miss: OWASP/NodeGoat — Server-Side Request Forgery (SSRF) in Research Route (NG-SSRF-01)**
   - **Evidence**: Missed expected static vulnerability (ssrf) in app/routes/research.js. (Source: Verified in OWASP/NodeGoat@c5cb68a7084e app/routes/research.js:11-12 needle.get(req.query.url + req.query.symbol))
   - **Action**: Inspect exact pattern in OWASP/NodeGoat (Verified in OWASP/NodeGoat@c5cb68a7084e app/routes/research.js:11-12 needle.get(req.query.url + req.query.symbol)) and extend Sentinel AST/taint rules without inflating FPs.
11. **[High] Benchmark Miss: juice-shop/juice-shop — Path Traversal / Null-Byte File Download in keyServer / fileServer (JS-PATH-01)**
   - **Evidence**: Missed expected static vulnerability (path-traversal) in routes/fileServer.ts. (Source: OWASP Juice Shop Poison Null Byte / Access Log / File Server routes)
   - **Action**: Inspect exact pattern in juice-shop/juice-shop (OWASP Juice Shop Poison Null Byte / Access Log / File Server routes) and extend Sentinel AST/taint rules without inflating FPs.
12. **[High] Benchmark Miss: juice-shop/juice-shop — Server-Side Request Forgery (SSRF) in Profile Image URL Upload (JS-SSRF-01)**
   - **Evidence**: Missed expected static vulnerability (ssrf) in routes/profileImageUrlUpload.ts. (Source: OWASP Juice Shop SSRF challenge in routes/profileImageUrlUpload.ts)
   - **Action**: Inspect exact pattern in juice-shop/juice-shop (OWASP Juice Shop SSRF challenge in routes/profileImageUrlUpload.ts) and extend Sentinel AST/taint rules without inflating FPs.
13. **[High] Benchmark Miss: juice-shop/juice-shop — Hardcoded Private Key / Signing Secret in Repository (JS-PRIVKEY-01)**
   - **Evidence**: Missed expected static vulnerability (secret-sec-private-key, secret-sec-jwt-literal) in lib/insecurity.ts. (Source: OWASP Juice Shop RSA private key committed in repo (encryptionkeys/ or lib/insecurity.ts))
   - **Action**: Inspect exact pattern in juice-shop/juice-shop (OWASP Juice Shop RSA private key committed in repo (encryptionkeys/ or lib/insecurity.ts)) and extend Sentinel AST/taint rules without inflating FPs.
14. **[High] Benchmark Miss: juice-shop/juice-shop — Open Redirect via routes/redirect.ts (JS-REDIRECT-01)**
   - **Evidence**: Missed expected static vulnerability (open-redirect) in routes/redirect.ts. (Source: OWASP Juice Shop Allowlist Bypass Redirect challenge in routes/redirect.ts)
   - **Action**: Inspect exact pattern in juice-shop/juice-shop (OWASP Juice Shop Allowlist Bypass Redirect challenge in routes/redirect.ts) and extend Sentinel AST/taint rules without inflating FPs.
15. **[Medium] Ingestion File Ceiling Truncation on Large Repositories**
   - **Evidence**: 2 repository/repositories hit the 800 analyzable-files limit (juice-shop/juice-shop, 732124645/qiwu-vue-admin).
   - **Action**: Prioritize backend/route/auth/config source files before test/i18n/docs files when approaching the 800-file ingestion ceiling.

## 6. Evidence & Remediation Quality

- Total unique repository findings: **151**
- Findings with usable source file/line/snippet evidence: **149 / 151**
- Findings with actionable remediation guidance: **151 / 151**
