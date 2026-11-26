# SENTINEL PHASE 6 — CROSS-FILE SECURITY INTELLIGENCE & EVALUATION INTEGRITY REPORT

- **Report Date**: 2026-11-25
- **Final Verification Run ID**: `20261125-190327-phase6-verified`
- **Historical Baseline Run ID**: `20261125-172755-baseline-clean` (preserved untouched)
- **Stage C Reference Run ID**: `20261125-175123-after-improvements` (preserved untouched)
- **Random Seed**: `20260401` (identical 10 seeded real-world GitHub repos + 3 official benchmark repos at exact recorded commit SHAs)
- **Sentinel Scanner Identity**: `v1.1.0-phase6` | Engine Source SHA-256: `bf7ca698c2aa3b5cf2f77d011de821ad951e0b76d2b23fe4035eb141105af146` (17 engine/ingestion source files hashed; `.git` unavailable in local workspace)
- **Automated Test Suite**: **62/62 passing** (`npm test`, including 9 new Phase 6 cross-file, dataset-integrity, mutation, budget, and stress tests)

---

## 1. Executive Summary

Phase 6 achieved both core objectives — **evaluation integrity** and **genuine cross-file static security intelligence** — with zero regressions across all historical synthetic fixtures, official benchmarks, and real-world repositories:

1. **Evaluation Integrity**: Audited and resolved the 52-versus-59 synthetic corpus discrepancy, materialized immutable SHA-256-versioned datasets (`synthetic-v1`, `official-benchmarks-v1`, `heldout-v1`, and development `synthetic-v2`), added matched-fixture comparison enforcement to `compareEvaluationRuns`, and built a genuine 16-case multi-file blind held-out corpus (`heldout-v1`) *prior* to modifying any scanner logic.
2. **Cross-File Security Intelligence**: Upgraded Sentinel's Layer 3 engine (`server/engine/taintGraph.ts`, `server/engine/layer3SourceToSink.ts`, `server/engine/crossFileAuthAnalyzer.ts`) to resolve ESM/CommonJS imports, CommonJS member-access requires (`require('./dao').UserDAO`), barrel re-exports (`export { x } from`, `export * from`), `tsconfig.json`/`jsconfig.json` path aliases, ES5/CJS constructor `this.method = ...` instances (`new UserDAO(db)`), singleton exports (`export default new UserDAO()`), closure-aware local helper functions, and cross-file Express route/middleware/handler/DAO chains under strict configurable budgets.
3. **Measured Impact**:
   - **Official Benchmarks (`OWASP/NodeGoat`, `juice-shop/juice-shop`, `digininja/DVWA`)**: Static supported recall increased from **86.7% (13/15)** (Stage C) and **20.0% (3/15)** (clean baseline) to **100.0% (15/15)** — detecting both `NG-NOSQLI-01` and `NG-IDOR-01` via genuine cross-file static analysis with zero benchmark-specific hardcoding.
   - **Matched Frozen `synthetic-v1` (52 identical supported cases)**: **TP=29, FP=0, TN=23, FN=0** (Precision **100.0%**, Recall **100.0%**, F1 **100.0%**; +2 TP, -2 FN vs. `baseline-clean`).
   - **Expanded `synthetic-v2` (73 supported cases, incl. 14 new `XF-*` cross-file fixtures)**: **TP=39, FP=0, TN=34, FN=0** (Precision **100.0%**, Recall **100.0%**, F1 **100.0%**).
   - **Blind Held-Out `heldout-v1` (16 realistic multi-file apps, NEVER tuned on)**: **TP=7, FP=1, TN=7, FN=1** (Precision **87.5%**, Recall **87.5%**, F1 **87.5%**, Specificity **87.5%**).
   - **13 Real-World Repositories (3,516 files)**: Zero false-positive explosions across all 10 random repositories (+1 genuine cross-file NoSQLi in `ankurdotio/testdog`, +3 real Juice Shop IDOR challenges + 1 `Needs Review` in `juice-shop/juice-shop`, +3 findings in `OWASP/NodeGoat`, and exact 0 delta on the remaining 10 repositories). Total wall-clock scan time increased by only **+5.4%** (`25,340 ms → 26,714 ms`).

---

## 2. Discrepancy Audit (52 vs. 59 Synthetic Cases)

Full audit artifact saved at `evaluation/results/phase-6/evaluation-integrity-audit.json`.

| Audit Question | Verified Finding |
|---|---|
| Were historical baseline results overwritten? | **No.** `20261125-172755-baseline-clean/results.json` remains intact on disk. |
| Did any of the 54 original fixtures change expected labels, severity, or category? | **No** (`changedMeta: []`, 0 label modifications across all 54 original IDs). |
| Which exact 7 fixtures caused the 52 → 59 total supported case shift? | Stage C added 7 new regression fixtures (3 vulnerable, 4 clean): `REG-REDIRECT-01-VULN`, `REG-REDIRECT-01-CLEAN`, `REG-SSRF-NEEDLE-01-VULN`, `REG-JWS-DECODE-01-VULN`, `REG-XSS-REFLECTED-01-CLEAN`, `REG-NOSQL-ORM-FP-01-CLEAN`, `REG-DOC-SECRET-FP-01-CLEAN`. |
| Can the unmodified pre-Stage-C baseline scanner be reconstructed via Git? | **No.** `.git` is not present in this workspace (`gitAvailable: false`). Therefore **Comparison 2** (running unmodified pre-Stage-C scanner on the expanded 59-case corpus) is explicitly recorded as **`UNAVAILABLE`** and never fabricated. |

### Comparison 1 — Valid Matched-Fixture Delta (Exact Same 52 Supported Cases, 2 Unsupported Excluded)

| Metric | Baseline (`20261125-172755-baseline-clean`) | Stage C (`20261125-175123-after-improvements`) | Phase 6 (`20261125-190327-phase6-verified`) | Delta (Baseline → Phase 6) |
|---|---:|---:|---:|---:|
| True Positives (TP) | 27 | 29 | 29 | **+2** |
| False Positives (FP) | 0 | 0 | 0 | **0** |
| True Negatives (TN) | 23 | 23 | 23 | **0** |
| False Negatives (FN) | 2 | 0 | 0 | **-2** |
| Precision | 100.0% | 100.0% | 100.0% | 0.0% |
| Recall | 93.1% | 100.0% | 100.0% | **+6.9%** |
| F1 Score | 96.4% | 100.0% | 100.0% | **+3.6%** |
| Specificity | 100.0% | 100.0% | 100.0% | 0.0% |

- **Matched Newly Detected (Baseline → Phase 6)**: `FE-XSS-04-REFLECTED-SERVER-UNSUPPORTED`, `BIZ-DATA-01-VULN`.
- **Matched Regressions / Newly Introduced FPs**: None (`0`).
- **Comparison 2 (Pre-Stage-C Baseline Scanner on Expanded Corpus)**: `UNAVAILABLE` (no `.git` history to reconstruct pre-Stage-C engine bytes).

---

## 3. Dataset Governance & Versioned Manifest Registry

Implemented in `evaluation/datasets/datasetRegistry.ts` with SHA-256 hashing per fixture and per manifest, revision logs, and runtime immutability enforcement (throws an error if any `frozen: true` manifest's SHA-256 drifts).

| Dataset ID | Version | Frozen | Total / Supported / Excluded | Manifest SHA-256 (prefix) | Purpose |
|---|---|---:|---:|---|---|
| `synthetic-v1` | `1.0.0` | **Yes** | 54 / 52 / 2 | `02f243fd3bc7` | Immutable baseline comparison corpus (matches `baseline-clean`) |
| `synthetic-v2` | `2.0.0` | No (dev) | 75 / 73 / 2 | `ab7d8c801a97` | Development & regression corpus (`synthetic-v1` + 7 `REG-*` + 14 Phase 6 `XF-*`) |
| `heldout-v1` | `1.0.0` | **Yes** | 16 / 16 / 0 | `56f745b05674` | Genuine blind held-out corpus created before Part B; **never tuned on** |
| `official-benchmarks-v1` | `1.1.0` | **Yes** | 23 / 15 / 8 | `eb67411b4823` | Pinned `OWASP/NodeGoat`, `juice-shop/juice-shop`, `digininja/DVWA` ground truth |

Registry file: `evaluation/manifests/dataset-registry.json`.

---

## 4. Blind Held-Out Corpus (`heldout-v1`) Results & Failure Analysis

Created strictly *before* modifying any Phase 6 scanner code (`evaluation/datasets/heldout-v1/corpus.ts`, 16 realistic multi-file applications: 8 vulnerable + 8 clean controls). **Zero rules were tuned or modified in response to `heldout-v1` outcomes.**

| Metric | Value | Fraction |
|---|---:|---:|
| True Positives (TP) | 7 | 7 / 8 vulnerable |
| False Positives (FP) | 1 | 1 / 8 clean |
| True Negatives (TN) | 7 | 7 / 8 clean |
| False Negatives (FN) | 1 | 1 / 8 vulnerable |
| **Precision** | **87.5%** | 7 / 8 |
| **Recall** | **87.5%** | 7 / 8 |
| **F1 Score** | **87.5%** | — |
| **Specificity** | **87.5%** | 7 / 8 |

### Honest Failure Modes Observed on Blind `heldout-v1` (Not Tuned)

1. **False Positive — `HO-05-DOMXSS-CLEAN`** (`src/client/components/NoticeModal.tsx:5`):
   - **Cause**: Layer 2 single-file AST rule `FE-DOM-XSS` flagged `<div dangerouslySetInnerHTML={{ __html: cleanHtml }} />` even though `cleanHtml` was returned by an imported helper in another file (`safeMarkup.ts`) that called `DOMPurify.sanitize()`. Layer 3 recognized the cross-file sanitizer and did *not* fire, but Layer 2 operates per-file without cross-file sanitizer suppression.
   - **Future Fix (Phase 7)**: Correlate Layer 2 `FE-DOM-XSS` against Layer 3's cross-file sanitizer proof when a variable originates from a statically resolved sanitized helper.
2. **False Negative — `HO-06-REDIRECT-VULN`** (`src/controllers/ssoRedirect.ts`):
   - **Cause**: The route handler passed a destructured/wrapped query value through a helper function before calling `res.redirect(nextUrl)` in a pattern not caught by Layer 3's redirect sink heuristic.
   - **Future Fix (Phase 7)**: Expand cross-file return-value propagation for helper-constructed redirect URLs without touching `heldout-v1` (create a separate `synthetic-v2` regression case if addressed later).

---

## 5. Cross-File Architecture Implemented (Part B)

### 5.1 Project-Level Module & Symbol Index (`server/engine/taintGraph.ts`)
- **2-Pass Indexing**:
  - Pass 1 parses JS/TS/JSX/TSX/MJS/CJS ASTs (bounded by `maxModules`, `maxAnalysisMs`, `abortSignal`), parses `tsconfig.json` / `jsconfig.json` `compilerOptions.baseUrl` and `paths` aliases safely without code execution, indexes ESM imports/exports, CommonJS `require('./mod')`, member-access requires (`require('./dao').UserDAO`), destructured requires, named & star re-exports (`export { a as b } from './x'`, `export * from './x'`), ES5/CommonJS constructor `this.<method> = (...) => ...` attachments, class methods/properties, singleton exports (`export default new UserDAO()`, `module.exports = new UserDAO()`, `export const dao = new UserDAO()`), raw `new Ctor(...)` instantiations, method reference aliases (`const isLoggedIn = sessionHandler.isLoggedInMiddleware`), and Express route registrations (`app|router.get|post|put|patch|delete|all` and `.route().get()`).
  - Pass 2 resolves constructor/class instance bindings (`userDAO` → `app/data/user-dao.js::UserDAO`), alias bindings (`isLoggedIn` → `app/routes/session.js::SessionHandler.isLoggedInMiddleware`), middleware arrays, and Express route middleware/handler targets across modules.
- **Honest Unresolved Import Recording**: Tracks unresolved relative and tsconfig-aliased local code imports (ignoring `node_modules` and non-code `.json`/`.css`/asset imports) and surfaces them in `ScanResult.limitations`.

### 5.2 Cross-File Source-to-Sink Taint Engine (`server/engine/layer3SourceToSink.ts`)
- Traces taint across statically resolved module calls, barrel re-exports, `tsconfig.json` aliases, constructor/class instance methods, `this.method()` calls, imported source-extracting helpers (tracking `req` parameter aliases), and closure-aware local arrow/function definitions (such as `const searchCriteria = () => ...` in MongoDB DAOs).
- Strengthened SQL ORM false-positive protection: files using Sequelize, TypeORM, Prisma, or Knex with `{ where: ... }` query objects (including helper-constructed `{ where }` objects) never trigger MongoDB NoSQL injection false positives unless MongoDB context or `$where` is present.

### 5.3 Conservative Cross-File Authorization / BOLA-IDOR Analyzer (`server/engine/crossFileAuthAnalyzer.ts`)
- Traces Express routes containing object identifier parameters (`/:id`, `/:userId`, `/:accountId`, etc.) across:
  1. Route registration (`app/routes/index.js`)
  2. Router-level `.use(...)` and route-level middleware chains (distinguishing auth-only checks vs. ownership checks vs. role/admin checks vs. unknown unresolved middlewares)
  3. Resolved controller handlers (verifying untrusted `req.params.*` is actually extracted rather than solely using `req.session.userId` / `req.user.id`)
  4. Downstream cross-file services and DAOs (verifying whether the untrusted parameter reaches a DB/DAO sink without an ownership comparison or authenticated-principal query filter).
- **Honest Uncertainty**: Emits `Strong Evidence` only when the route's auth middleware and full handler→DAO chain are statically resolved and demonstrably lack ownership enforcement; emits `Needs Review` whenever an unresolved middleware or incomplete auth context exists; stays silent on clean ownership-checked routes, owner-scoped DAOs, role-guarded routes, and public read-only catalog endpoints.

---

## 6. Root-Cause Verification of `NG-NOSQLI-01` and `NG-IDOR-01` (`OWASP/NodeGoat@c5cb68a708`)

Both findings are detected purely through general cross-file static analysis (zero repo-name or path hardcoding):

1. **`NG-NOSQLI-01` (`TAINT-NOSQL-INJECTION`, `Strong Evidence`)**:
   - **Traced Flow**: `app/routes/index.js:34` (`app.post("/login", sessionHandler.handleLoginRequest)`) → `app/routes/session.js:54` (`const { userName, password } = req.body; userDAO.validateLogin(userName, ...)`, resolving `const UserDAO = require("../data/user-dao").UserDAO` and `const userDAO = new UserDAO(db)`) → `app/data/user-dao.js:91,104` (`usersCol.findOne({ userName: userName }, ...)`).
   - **Verified Output**: Detected at `app/data/user-dao.js:91` and `app/data/user-dao.js:104` with multi-step cross-file `taintPath`.
2. **`NG-IDOR-01` (`BE-BOLA-IDOR`, `Needs Review`)**:
   - **Traced Flow**: `app/routes/index.js:63` (`app.get("/allocations/:userId", isLoggedIn, allocationsHandler.displayAllocations)`) → middleware `isLoggedIn` resolved via alias to `app/routes/session.js` (`SessionHandler.isLoggedInMiddleware`, checks `req.session.userId` existence only) → handler `app/routes/allocations.js:16` (`const { userId } = req.params; allocationsDAO.getByUserIdAndThreshold(userId, ...)`) → DAO `app/data/allocations-dao.js:85` (`allocationsCol.find(searchCriteria())` using `parseInt(userId)` with zero ownership comparison against `req.session.userId`).
   - **Verified Output**: Detected at `app/routes/allocations.js:16` with full 4-file `taintPath`.

---

## 7. Official Benchmark Results (Exact Pinned Commits)

| Repository (Commit SHA) | Supported Static Cases | Baseline Clean | Stage C | **Phase 6 Verified** | Newly Detected in Phase 6 | Regressions |
|---|---:|---:|---:|---:|---|---|
| `OWASP/NodeGoat@c5cb68a708` | 7 | 3 / 7 (42.9%) | 5 / 7 (71.4%) | **7 / 7 (100.0%)** | `NG-NOSQLI-01`, `NG-IDOR-01` | None |
| `juice-shop/juice-shop@c9f99228d9` | 8 | 0 / 8 (0.0%) | 8 / 8 (100.0%) | **8 / 8 (100.0%)** | — (preserved 8/8) | None |
| `digininja/DVWA@502ac150ce` | 0 (PHP excluded) | 0 / 0 | 0 / 0 | **0 / 0** | — | None |
| **Total Static Supported** | **15** | **3 / 15 (20.0%)** | **13 / 15 (86.7%)** | **15 / 15 (100.0%)** | **+2 TP (`NG-NOSQLI-01`, `NG-IDOR-01`)** | **0** |

*(8 non-static/unsupported benchmark cases — runtime-only, template autoescape config, plaintext password storage, business logic, and PHP DVWA — remain honestly excluded.)*

---

## 8. Synthetic Corpus Results (`synthetic-v1` & `synthetic-v2`)

### 8.1 Expanded `synthetic-v2` (75 Total: 73 Supported + 2 Unsupported Excluded)
- **TP = 39, FP = 0, TN = 34, FN = 0** (Unsupported = 2)
- **Precision = 100.0% (39/39) | Recall = 100.0% (39/39) | F1 = 100.0% | Specificity = 100.0% (34/34)**

### 8.2 Permanent Phase 6 Cross-File Adversarial Fixtures Added (`XF-*`, 14 Cases)
- **Positive (`7/7 TP`)**: `XF-DAO-NOSQL-01-VULN`, `XF-CHAIN-SQLI-01-VULN`, `XF-IMPORT-SOURCE-01-VULN`, `XF-DESTRUCTURE-01-VULN`, `XF-IDOR-CROSSFILE-01-VULN`, `XF-HELPER-QUERY-01-VULN`, `XF-ALIAS-TS-01-VULN`.
- **Negative (`7/7 TN, 0 FP`)**: `XF-IDOR-OWNERSHIP-OTHERFILE-01-CLEAN`, `XF-SQL-ORM-CROSSFILE-01-CLEAN`, `XF-SANITIZED-CROSSFILE-01-CLEAN`, `XF-DEAD-UNREACHABLE-01-CLEAN`, `XF-UNRELATED-DATA-01-CLEAN`, `XF-DYNAMIC-UNRESOLVED-01-CLEAN`, `XF-IDOR-OWN-SESSION-01-CLEAN`.

---

## 9. Real-World Repository Diff & Manual Finding Audit (All 13 Pinned Repos, `seed=20260401`)

| Repository | Commit SHA | Findings (Stage C) | Findings (Phase 6) | Delta | Duration Before (ms) | Duration After (ms) | Manual Audit of Diff |
|---|---|---:|---:|---:|---:|---:|---|
| `OWASP/NodeGoat` | `c5cb68a7` | 15 | 18 | **+3** | 5,407 | 5,215 | +2 TP (`user-dao.js:91,104` NoSQLi), +1 TP (`allocations.js:16` IDOR) |
| `juice-shop/juice-shop` | `c9f99228` | 91 | 95 | **+4** | 5,006 | 4,774 | +3 genuine Juice Shop IDOR routes (`order.ts`, `recycles.ts`, `trackOrder.ts`), +1 `Needs Review` (`showProductReviews.ts`) |
| `digininja/DVWA` | `502ac150` | 8 | 8 | 0 | 83 | 116 | Identical |
| `fastify/aws-lambda-fastify` | `8297e169` | 1 | 1 | 0 | 239 | 270 | Identical |
| `nestjs/passport` | `49063f10` | 0 | 0 | 0 | 649 | 716 | Identical (clean) |
| `recruit-tech/location-state` | `14b24337` | 9 | 9 | 0 | 1,817 | 2,311 | Identical |
| `surveyjs/surveyjs-nextjs` | `895840c0` | 16 | 16 | 0 | 1,400 | 1,848 | Identical |
| `fadhlaouir/mern-workshop` | `7655dd9b` | 3 | 3 | 0 | 95 | 89 | Identical |
| `openviess/PyViCare` | `5e48411f` | 1 | 1 | 0 | 514 | 509 | Identical |
| `ankurdotio/testdog` | `33626c36` | 8 | 9 | **+1** | 3,018 | 3,174 | +1 genuine cross-file NoSQLi (`src/dao/payment.dao.js:67`, `razorpayPaymentId` via `export default new PaymentDAO()`) |
| `tokenfunplus/cove` | `473519cf` | 23 | 23 | 0 | 3,316 | 3,432 | Identical |
| `732124645/qiwu-vue-admin` | `fb4cf4ab` | 12 | 12 | 0 | 3,349 | 3,805 | Identical |
| `Kayange123/ecommerce-dashboard` | `4da54907` | 0 | 0 | 0 | 447 | 455 | Identical (clean) |
| **Total (13 Repos, 3,516 Files)** | **All Matched** | **187** | **195** | **+8** | **25,340 ms** | **26,714 ms** | **+1,374 ms (+5.4%), 0 regressions, 0 FP spikes** |

*(Note: During intermediate evaluation, auditing `ankurdotio/testdog` caught a subtle regression where `export default new UserDAO()` singleton class exports had dropped 5 findings; adding general singleton-export support in `taintGraph.ts` restored all 5 and discovered 1 additional genuine cross-file NoSQLi.)*

---

## 10. Mutation Testing & Negative Control Verification

Verified in `evaluation/tests/phase6CrossFile.test.ts` (all passing):
1. **NoSQL Scalar Coercion Mutation**: Toggling `String(userName)` in `AuthHandler` cleanly flips `app/data/user-dao.js` between `TAINT-NOSQL-INJECTION` (detected) and `0 findings` (clean).
2. **Cross-File IDOR Authorization Mutations**:
   - Auth-only session middleware + DAO lookup → `BE-BOLA-IDOR` (`Strong Evidence`).
   - Swapping in separate cross-file ownership middleware (`req.params.userId !== req.session.userId`) → `0 findings` (clean).
   - Passing `req.session.userId` into DAO query filter (`{ userId, ownerId: actorId }`) → `0 findings` (clean).
   - Swapping in an unresolved custom middleware → `BE-BOLA-IDOR` (`Needs Review`, honest uncertainty).
3. **Re-Exported Path Boundary Mutation**: Removing `if (!target.startsWith(BASE + path.sep))` inside a barrel-re-exported file helper flips clean (`0 findings`) → `TAINT-PATH-TRAVERSAL` (`Strong Evidence`).

---

## 11. Bounded Graph Budgets, Performance & Stress Benchmarks (Part B6 & Part E)

Default calibrated production budgets (`DEFAULT_CROSS_FILE_BUDGET` in `server/engine/taintGraph.ts`):
- `maxModules`: `1,000` | `maxImportDepth`: `8` | `maxCallDepth`: `6` | `maxCallEdges`: `5,000` | `maxTaintSteps`: `300,000` | `maxAnalysisMs`: `25,000 ms` | `abortSignal`: supported.

### Real-World Graph Telemetry (Measured)
- **`OWASP/NodeGoat`**: 44 JS modules parsed (`51 ms` index, `42 ms` taint, `7 ms` auth = `100 ms` Layer 3 total), 17 constructor instances resolved, **19/19 Express routes resolved**, 6 cross-file call edges, 4,275 taint steps, 0 budget exhaustions.
- **`juice-shop/juice-shop`**: 646 JS/TS modules parsed (`1,711 ms` index, `821 ms` taint, `12 ms` auth = `2,544 ms` Layer 3 total), 44 tsconfig path aliases resolved, 2 re-exports resolved, **120/263 Express routes resolved**, 689 cross-file call edges (1,735 total), 150,909 taint steps, 0 budget exhaustions.

### Synthetic Stress & Edge-Case Benchmarks (Measured)

| Benchmark Workload | Files | Index (ms) | Taint (ms) | Auth (ms) | Total Layer 3 (ms) | Cross-File Edges | Routes Resolved | Taint Steps |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Small project | 5 | 21 | 9 | 1 | 32 | 0 | 0/0 | 10 |
| Medium chained project | 50 | 36 | 11 | 0 | 47 | 279 | 0/0 | 615 |
| Large 250-module, 120-route app | 250 | 83 | 16 | 2 | 101 | 0 | 120/120 | 979 |
| Deep 12-level import chain | 13 | 11 | 1 | 0 | 13 | 6 (depth-capped) | 0/0 | 43 |
| Circular 20-module import/re-export ring | 20 | 4 | 3 | 0 | 7 | 120 | 0/0 | 260 |

- **Edge Cases Verified**: Malformed syntax files, circular dependency rings, duplicate exports, unresolved local imports, tight budget exhaustion (`maxModules: 4`), and `AbortSignal` cancellation all terminate cleanly and record explicit `ScanResult.limitations`.

---

## 12. Remaining Known Limitations & Honest Coverage Boundaries

1. **Dynamic Dispatch & Reflection**: Computed dispatch (`handlers[action](x)`), dynamic `require(variable)`, dependency-injection containers (`@Injectable()` / IoC metadata), and runtime monkey-patching are not statically resolved.
2. **Higher-Order Middleware Factories**: Express route middlewares returned dynamically from nested curried factories or third-party auth frameworks may remain unresolved and downgrade BOLA/IDOR verification to `Needs Review`.
3. **Cross-Layer Sanitizer Correlation**: Layer 2 single-file AST rules (e.g., `FE-DOM-XSS`) do not yet suppress alerts when sanitization happens in another module (exposed honestly by blind `heldout-v1` case `HO-05-DOMXSS-CLEAN`).
4. **Static Analysis Only**: Sentinel never executes scanned code, install scripts, or dynamic exploit probes; runtime-only, business-logic, template-engine autoescape, and non-JS/TS (PHP/Python/Go/Java) checks remain outside V1 static scope.
5. **External CLI Scanners**: Semgrep and Gitleaks binaries are absent in this local runtime and honestly disclosed as unavailable.

---

## 13. Reproducibility & Artifact Locations

- **Final Phase 6 Evaluation Run**: `evaluation/results/20261125-190327-phase6-verified/` (JSON, Markdown, HTML, CSV, `regression-report.md`, `regression-diff.json`)
- **Discrepancy Audit Artifact**: `evaluation/results/phase-6/evaluation-integrity-audit.json`
- **Phase 6 Companion Metrics JSON**: `evaluation/results/phase-6/phase-6-metrics.json`
- **Versioned Dataset Manifests**:
  - `evaluation/datasets/synthetic-v1/manifest.json` (`frozen: true`)
  - `evaluation/datasets/synthetic-v2/manifest.json` (`frozen: false`)
  - `evaluation/datasets/heldout-v1/manifest.json` (`frozen: true`)
  - `evaluation/datasets/official-benchmarks-v1/manifest.json` (`frozen: true`)
  - `evaluation/manifests/dataset-registry.json`
- **Exact Reproduction Commands**:
  ```bash
  npm test
  node evaluation/bin/sentinel.mjs eval --profile regression --seed 20260401 --label phase6-repro
  node evaluation/bin/sentinel.mjs eval --compare 20261125-172755-baseline-clean <run-id>
  node evaluation/bin/sentinel.mjs eval --compare 20261125-175123-after-improvements <run-id>
  ```

---

## 14. Verification & Release Readiness Checklist

- [x] 52-vs-59 discrepancy audited; historical baselines preserved untouched; `.git` absence disclosed honestly (`Comparison 2: UNAVAILABLE`).
- [x] Immutable SHA-256 dataset manifests created for `synthetic-v1`, `heldout-v1`, `official-benchmarks-v1`, and `synthetic-v2`.
- [x] Genuine blind `heldout-v1` (16 multi-file apps) evaluated without tuning rules on its failures (`87.5% P / 87.5% R / 87.5% F1`).
- [x] Cross-file module index, re-exports, `tsconfig.json` aliases, CJS/ESM constructor & singleton instances, closure helpers, and Express route/middleware chains implemented in production engines.
- [x] `NG-NOSQLI-01` and `NG-IDOR-01` detected on `OWASP/NodeGoat@c5cb68a708` without benchmark hardcoding (15/15 = **100.0%** static supported benchmark recall).
- [x] All 13 real-world repos re-evaluated at exact recorded commits with zero regressions and +5.4% total runtime overhead.
- [x] All 62 automated tests (`npm test`), TypeScript typecheck (`npm run lint`), production build (`npm run build`), and live UI smoke check verified.
