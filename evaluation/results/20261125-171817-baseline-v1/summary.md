# Sentinel Security Evaluation Lab Report — baseline-v1

- **Run ID**: `20261125-171817-baseline-v1`
- **Profile**: `quick`
- **Random Seed**: `20260401`
- **Runtime**: Node v22.23.5 on linux-x64
- **Duration**: 33366 ms (Total scan time: 26409 ms, Peak RSS: 551 MB)
- **Crashes / Timeouts**: 0 / 0

## 1. Controlled Synthetic Corpus Metrics (Verified Ground Truth — Supported Scope Only)

> Methodology: Evaluated across **52 supported fixtures** (2 explicitly unsupported fixtures excluded from FN/FP).

| Metric | Value |
|---|---|
| True Positives (TP) | 1 |
| False Positives (FP) | 0 |
| True Negatives (TN) | 23 |
| False Negatives (FN) | 28 |
| Unsupported Excluded | 2 |
| **Precision** `TP/(TP+FP)` | **100.0% (1/1)** |
| **Recall** `TP/(TP+FN)` | **3.5% (1/29)** |
| **F1 Score** | **6.7%** |
| **Specificity** `TN/(TN+FP)` | 100.0% (23/23) |
| **False Positive Rate** | 0.0% (0/23) |
| **False Negative Rate** | 96.5% (28/29) |

### Synthetic Metrics by Category
| Category | Supported | Unsupported | TP | FP | TN | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---|---|---|
| API & Backend | 14 | 0 | 0 | 0 | 6 | 8 | N/A (0/0) | 0.0% (0/8) | N/A (0 denominator) |
| Auth & Authz | 8 | 0 | 0 | 0 | 4 | 4 | N/A (0/0) | 0.0% (0/4) | N/A (0 denominator) |
| Business & Data | 3 | 0 | 0 | 0 | 1 | 2 | N/A (0/0) | 0.0% (0/2) | N/A (0 denominator) |
| Dependencies & Secrets | 5 | 0 | 1 | 0 | 2 | 2 | 100.0% (1/1) | 33.3% (1/3) | 50.0% |
| Frontend | 10 | 0 | 0 | 0 | 4 | 6 | N/A (0/0) | 0.0% (0/6) | N/A (0 denominator) |
| Injection | 12 | 2 | 0 | 0 | 6 | 6 | N/A (0/0) | 0.0% (0/6) | N/A (0 denominator) |

## 2. Official Known-Vulnerable Benchmark Results

> Methodology: **17** statically detectable supported benchmark cases evaluated (**3** runtime-only / business-logic / unsupported-language cases excluded from FN).

- **Static Supported Benchmark Recall**: **11.8% (2/17)** (TP=2, FN=15, Excluded=3)

| Repository | Commit SHA | Language | Files Analyzed / Discovered | Unique Findings | Duration (ms) | Security Test Artifacts |
|---|---|---|---:|---:|---:|---:|
| OWASP/NodeGoat | `c5cb68a708` | HTML | 86 / 111 | 15 | 3125 | 5 |
| juice-shop/juice-shop | `c9f99228d9` | TypeScript | 800 / 1498 | 60 | 2742 | 120 |

### Benchmark Ground-Truth Case Breakdown
| Case ID | Repository | Category | Kind | Classification | Matched Location(s) | Notes |
|---|---|---|---|---|---|---|
| NG-EVAL-01 | OWASP/NodeGoat | Injection | static_detectable | **TP** | app/routes/contributions.js:32, app/routes/contributions.js:33 | Detected 3 matching finding(s): Dynamic Code Execution via `eval()` (app/routes/contributions.js:32). |
| NG-NOSQLI-01 | OWASP/NodeGoat | Injection | static_detectable | **FN** | — | Missed expected static vulnerability (nosql-injection) in app/data/user-dao.js. |
| NG-HASH-01 | OWASP/NodeGoat | Auth & Authz | static_detectable | **FN** | — | Missed expected static vulnerability (weak-password-hash) in app/data/user-dao.js. |
| NG-CSRF-01 | OWASP/NodeGoat | API & Backend | static_detectable | **FN** | other:app/routes/index.js:34 | Missed in expected target file (server.js), though 1 finding(s) of this family appeared elsewhere in repo. |
| NG-HEADERS-01 | OWASP/NodeGoat | API & Backend | static_detectable | **TP** | server.js:15 | Detected 1 matching finding(s): Missing Express Security Header Middleware (Helmet / CSP / Frame Protection) (server.js:15). |
| NG-REDIRECT-01 | OWASP/NodeGoat | Frontend | static_detectable | **FN** | — | Missed expected static vulnerability (open-redirect) in app/routes/index.js. |
| NG-SSRF-01 | OWASP/NodeGoat | API & Backend | static_detectable | **FN** | — | Missed expected static vulnerability (ssrf) in app/routes/research.js. |
| NG-IDOR-01 | OWASP/NodeGoat | Auth & Authz | static_detectable | **FN** | — | Missed expected static vulnerability (bola-idor) in app/routes/allocations.js. |
| NG-XSS-TEMPLATE-01 | OWASP/NodeGoat | Frontend | config_deployment | **UNSUPPORTED** | — | Swig template engine autoescape config & .html template XSS analysis is not implemented in Sentinel V1. |
| NG-DOCKER-01 | OWASP/NodeGoat | API & Backend | config_deployment | **FN** | — | Missed expected static vulnerability (dockerfile-runs-as-root, dockerfile-unpinned-latest) in Dockerfile. |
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

## 3. Randomly Sampled Real-World GitHub Repositories (Candidates Requiring Review)

> **Important**: Random repositories have **no verified ground truth**. Findings below are **candidates requiring manual triage**—false-positive and false-negative rates are intentionally NOT computed on unverified repositories.

| Repository | Commit SHA | Language | Stars | Size (KB) | Files Analyzed / Discovered | Candidate Findings (C/H/M/L) | Duration (ms) | Security Tests Found |
|---|---|---|---:|---:|---:|---|---:|---:|
| fastify/aws-lambda-fastify | `8297e169ef` | JavaScript | 560 | 405 | 20 / 26 | 1 (0/0/0/1) | 125 | 3 |
| nestjs/passport | `49063f10c0` | TypeScript | 560 | 7668 | 42 / 50 | 0 (0/0/0/0) | 597 | 10 |
| recruit-tech/location-state | `14b24337e8` | TypeScript | 124 | 3612 | 160 / 170 | 9 (0/0/0/9) | 532 | 1 |
| surveyjs/surveyjs-nextjs | `895840c0f5` | TypeScript | 44 | 1024 | 248 / 281 | 16 (0/2/0/14) | 1573 | 7 |
| fadhlaouir/mern-workshop | `7655dd9be5` | JavaScript | 19 | 56 | 24 / 31 | 3 (0/0/1/2) | 1496 | 0 |
| openviess/PyViCare | `5e48411f73` | Python | 171 | 2642 | 184 / 190 | 1 (0/0/1/0) | 364 | 4 |
| ankurdotio/testdog | `33626c3688` | JavaScript | 62 | 110 | 64 / 69 | 8 (5/1/1/1) | 2804 | 5 |
| tokenfunplus/cove | `473519cfd7` | TypeScript | 149 | 6573 | 696 / 766 | 23 (0/18/3/2) | 3632 | 40 |
| 732124645/qiwu-vue-admin | `fb4cf4abbf` | TypeScript | 91 | 6671 | 800 / 2523 | 7 (2/4/0/1) | 5255 | 120 |
| Kayange123/ecommerce-dashboard | `4da54907a0` | TypeScript | 35 | 2070 | 164 / 172 | 0 (0/0/0/0) | 4164 | 12 |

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
2. **[Critical] Benchmark Miss: OWASP/NodeGoat — Weak Cryptographic Password Hashing (MD5) in user-dao.js (NG-HASH-01)**
   - **Evidence**: Missed expected static vulnerability (weak-password-hash) in app/data/user-dao.js. (Source: OWASP NodeGoat A2/A3 Cryptographic storage lesson in app/data/user-dao.js)
   - **Action**: Inspect exact pattern in OWASP/NodeGoat (OWASP NodeGoat A2/A3 Cryptographic storage lesson in app/data/user-dao.js) and extend Sentinel AST/taint rules without inflating FPs.
3. **[Critical] Benchmark Miss: OWASP/NodeGoat — Insecure Direct Object Reference (IDOR) in Allocations Route (NG-IDOR-01)**
   - **Evidence**: Missed expected static vulnerability (bola-idor) in app/routes/allocations.js. (Source: OWASP NodeGoat A4 IDOR lesson: app/routes/allocations.js reads req.params.userId without verifying against session userId)
   - **Action**: Inspect exact pattern in OWASP/NodeGoat (OWASP NodeGoat A4 IDOR lesson: app/routes/allocations.js reads req.params.userId without verifying against session userId) and extend Sentinel AST/taint rules without inflating FPs.
4. **[Critical] Benchmark Miss: juice-shop/juice-shop — SQL Injection in Login / Search Routes via Sequelize models.sequelize.query() (JS-SQLI-01)**
   - **Evidence**: Missed in expected target file (routes/login.ts), though 11 finding(s) of this family appeared elsewhere in repo. (Source: OWASP Juice Shop SQL Injection challenges (routes/login.ts, routes/search.ts))
   - **Action**: Inspect exact pattern in juice-shop/juice-shop (OWASP Juice Shop SQL Injection challenges (routes/login.ts, routes/search.ts)) and extend Sentinel AST/taint rules without inflating FPs.
5. **[Critical] Benchmark Miss: juice-shop/juice-shop — NoSQL Injection in Reviews / Orders Routes (JS-NOSQLI-01)**
   - **Evidence**: Missed in expected target file (routes/showProductReviews.ts), though 7 finding(s) of this family appeared elsewhere in repo. (Source: OWASP Juice Shop NoSQL Injection challenges (routes/showProductReviews.ts, routes/updateProductReviews.ts))
   - **Action**: Inspect exact pattern in juice-shop/juice-shop (OWASP Juice Shop NoSQL Injection challenges (routes/showProductReviews.ts, routes/updateProductReviews.ts)) and extend Sentinel AST/taint rules without inflating FPs.
6. **[Critical] Benchmark Miss: juice-shop/juice-shop — Weak MD5 Password Hashing in lib/insecurity.ts (JS-HASH-01)**
   - **Evidence**: Missed expected static vulnerability (weak-password-hash) in lib/insecurity.ts. (Source: OWASP Juice Shop lib/insecurity.ts hash() uses crypto.createHash("md5"))
   - **Action**: Inspect exact pattern in juice-shop/juice-shop (OWASP Juice Shop lib/insecurity.ts hash() uses crypto.createHash("md5")) and extend Sentinel AST/taint rules without inflating FPs.
7. **[Critical] Benchmark Miss: juice-shop/juice-shop — JWT Weak Verification / Unsigned Token Handling in lib/insecurity.ts (JS-JWT-01)**
   - **Evidence**: Missed expected static vulnerability (weak-jwt-verification) in lib/insecurity.ts. (Source: OWASP Juice Shop JWT challenges (jwt.decode in lib/insecurity.ts))
   - **Action**: Inspect exact pattern in juice-shop/juice-shop (OWASP Juice Shop JWT challenges (jwt.decode in lib/insecurity.ts)) and extend Sentinel AST/taint rules without inflating FPs.
8. **[High] Injection / SQL Injection (INJ-SQLI-01-VULN)**
   - **Evidence**: Missed expected vulnerability (sql-injection) in server/routes/users.ts. Total findings produced: 1.
   - **Action**: Add or strengthen AST/taint sink coverage for SQL Injection and keep INJ-SQLI-01-VULN as a permanent regression guard.
9. **[High] Injection / SQL Injection (INJ-SQLI-02-MULTIFILE-VULN)**
   - **Evidence**: Missed expected vulnerability (sql-injection) in server/routes/orders.ts. Total findings produced: 1.
   - **Action**: Add or strengthen AST/taint sink coverage for SQL Injection and keep INJ-SQLI-02-MULTIFILE-VULN as a permanent regression guard.
10. **[High] Injection / SQL Injection (INJ-SQLI-03-WRONG-SAN-VULN)**
   - **Evidence**: Missed expected vulnerability (sql-injection) in server/routes/search.ts. Total findings produced: 1.
   - **Action**: Add or strengthen AST/taint sink coverage for SQL Injection and keep INJ-SQLI-03-WRONG-SAN-VULN as a permanent regression guard.
11. **[High] Injection / NoSQL Injection (INJ-NOSQLI-01-VULN)**
   - **Evidence**: Missed expected vulnerability (nosql-injection) in server/routes/login.ts. Total findings produced: 1.
   - **Action**: Add or strengthen AST/taint sink coverage for NoSQL Injection and keep INJ-NOSQLI-01-VULN as a permanent regression guard.
12. **[High] Injection / Command Injection (INJ-CMDI-01-VULN)**
   - **Evidence**: Missed expected vulnerability (command-injection) in server/routes/diagnostics.ts. Total findings produced: 1.
   - **Action**: Add or strengthen AST/taint sink coverage for Command Injection and keep INJ-CMDI-01-VULN as a permanent regression guard.
13. **[High] Injection / Code Injection (INJ-CODE-01-VULN)**
   - **Evidence**: Missed expected vulnerability (dynamic-code-execution) in server/routes/calc.ts. Total findings produced: 1.
   - **Action**: Add or strengthen AST/taint sink coverage for Code Injection and keep INJ-CODE-01-VULN as a permanent regression guard.
14. **[High] Frontend / DOM-based XSS (FE-XSS-01-DOM-VULN)**
   - **Evidence**: Missed expected vulnerability (dom-xss) in src/components/Banner.tsx. Total findings produced: 1.
   - **Action**: Add or strengthen AST/taint sink coverage for DOM-based XSS and keep FE-XSS-01-DOM-VULN as a permanent regression guard.
15. **[High] Frontend / Unsafe HTML Rendering (FE-XSS-02-REACT-HTML-VULN)**
   - **Evidence**: Missed expected vulnerability (dom-xss) in src/components/CommentCard.tsx. Total findings produced: 1.
   - **Action**: Add or strengthen AST/taint sink coverage for Unsafe HTML Rendering and keep FE-XSS-02-REACT-HTML-VULN as a permanent regression guard.
16. **[High] Frontend / Stored XSS Patterns (FE-XSS-03-STORED-API-VULN)**
   - **Evidence**: Missed expected vulnerability (dom-xss) in src/client/feed.ts. Total findings produced: 1.
   - **Action**: Add or strengthen AST/taint sink coverage for Stored XSS Patterns and keep FE-XSS-03-STORED-API-VULN as a permanent regression guard.
17. **[High] Frontend / Reflected XSS (FE-XSS-04-REFLECTED-SERVER-UNSUPPORTED)**
   - **Evidence**: Missed expected vulnerability (reflected-xss, dom-xss) in server/routes/echo.ts. Total findings produced: 0.
   - **Action**: Add or strengthen AST/taint sink coverage for Reflected XSS and keep FE-XSS-04-REFLECTED-SERVER-UNSUPPORTED as a permanent regression guard.
18. **[High] Frontend / Unsafe URL Handling (FE-URL-01-REDIRECT-VULN)**
   - **Evidence**: Missed expected vulnerability (open-redirect) in src/client/redirect.ts. Total findings produced: 1.
   - **Action**: Add or strengthen AST/taint sink coverage for Unsafe URL Handling and keep FE-URL-01-REDIRECT-VULN as a permanent regression guard.
19. **[High] Frontend / Insecure Browser Storage (FE-STORAGE-01-VULN)**
   - **Evidence**: Missed expected vulnerability (token-in-webstorage) in src/client/auth.ts. Total findings produced: 1.
   - **Action**: Add or strengthen AST/taint sink coverage for Insecure Browser Storage and keep FE-STORAGE-01-VULN as a permanent regression guard.
20. **[High] Auth & Authz / JWT Validation Failures (AUTH-JWT-01-VULN)**
   - **Evidence**: Missed expected vulnerability (weak-jwt-verification) in server/middleware/auth.ts. Total findings produced: 1.
   - **Action**: Add or strengthen AST/taint sink coverage for JWT Validation Failures and keep AUTH-JWT-01-VULN as a permanent regression guard.

## 6. Evidence & Remediation Quality

- Total unique repository findings: **143**
- Findings with usable source file/line/snippet evidence: **142 / 143**
- Findings with actionable remediation guidance: **143 / 143**
