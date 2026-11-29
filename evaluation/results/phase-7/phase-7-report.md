# SENTINEL PHASE 7 — GENERALISATION, DETECTION QUALITY & INDEPENDENT VALIDATION REPORT

- **Generated**: 2026-11-26T18:51:30.673Z
- **Scanner Version**: `1.2.0-phase7`
- **Engine Source SHA-256**: `030204a6bd486c705a3ec45e62feac3bf102290185850afd96076d0056132d2a` (17 files hashed)
- **Execution Environment**: Local single-user runtime (Linux 4.19.0-gvisor x64, Node v22.23.5)

## 1. Executive Summary

Phase 7 evaluated whether Sentinel’s strong benchmark performance generalises to unfamiliar multi-file JavaScript/TypeScript applications, hardened core static-analysis and data-flow semantics, introduced per-rule quality diagnostics and structured Analysis Completeness reporting, and expanded real-world repository evaluation without fabricating metrics or tuning on blind test cases.

| Evaluation Corpus | Exposure Status | Cases (Supported) | Phase 6 Baseline | Phase 7 Final | Delta / Outcome |
|---|---|---:|---|---|---|
| `synthetic-v1` (frozen) | `development` | 52 | TP=29 FP=0 TN=23 FN=0 (F1 100%) | TP=29 FP=0 TN=23 FN=0 (F1 100.0%) | 0 regressions (offline deterministic OSV) |
| `synthetic-v2` (frozen) | `development` | 73 | TP=39 FP=0 TN=34 FN=0 (F1 100%) | TP=39 FP=0 TN=34 FN=0 (F1 100.0%) | 0 regressions |
| `synthetic-v3` (Phase 7 regressions) | `development` | 96 | N/A | TP=49 FP=0 TN=47 FN=0 (F1 100.0%) | +23 Phase 7 pos/neg regression fixtures |
| `heldout-v1` (frozen) | `exposed_validation` | 16 | TP=7 FP=1 TN=7 FN=1 (F1 87.5%) | TP=8 FP=0 TN=8 FN=0 (F1 100.0%) | HO-05 FP & HO-06 FN resolved via root-cause fixes |
| **`heldout-v2` (frozen, UNSEEN)** | **`blind_heldout`** | **32** | **TP=10 FP=1 TN=15 FN=6 (P 90.9%, R 62.5%, F1 74.1%)** | **TP=14 FP=0 TN=16 FN=2 (P 100.0% (14/14), R 87.5% (14/16), F1 93.3%)** | **Genuine blind improvement (+4 TP, -1 FP); NEVER tuned on `heldout-v2`** |
| `official-benchmarks-v1` (frozen) | `official_benchmark` | 15 | 15/15 (100% static recall) | 15/15 (100.0% (15/15)) | 0 regressions |
| Phase 6 Historical 13-Repo Cohort | `unverified_discovery` | 3516 files | 195 findings (26714ms) | 202 findings (17064ms) | -9650ms (-36.12%) |
| Expanded Real-World Corpus | `unverified_discovery` | 27 repos / 4849 files | 13 repos / 3,516 files | 27 repos / 4849 files | 309 candidate findings across 27 pinned repos |

## 2. Dataset Governance and Reclassification of `heldout-v1`

All Phase 6 frozen datasets (`synthetic-v1`, `synthetic-v2`, `heldout-v1`, `official-benchmarks-v1`) and Phase 6 result directories remain byte-for-byte untouched and SHA-256 verified by `ensureVersionedDatasetManifests()`.

- **`heldout-v1` Reclassification**: Previously blind in Phase 6, `heldout-v1` is now formally classified as `exposureStatus: "exposed_validation"` in `datasetRegistry.ts` because its two failure cases (`HO-05-DOMXSS-CLEAN` and `HO-06-REDIRECT-VULN`) were publicly reported and forensically analyzed. Its original manifest and SHA-256 (`56f745b05674...`) were preserved unchanged.
- **`heldout-v2` Creation & Freeze**: A brand-new 32-case multi-file JS/TS application corpus (`heldout-v2`, 16 vulnerable + 16 clean controls, SHA-256 `4d9d0790f7b8a398...`) was authored and frozen BEFORE any Phase 7 scanner changes. During Phase 7 development, only an aggregate Phase 6 baseline score was recorded (`TP=10, FP=1, TN=15, FN=6`) with individual failure IDs withheld. `heldout-v2` was executed ONCE after all Phase 7 engine edits were frozen.
- **Deterministic Offline OSV Note**: During live OSV verification, `api.osv.dev` published newly disclosed 2026 advisories affecting `lodash@4.17.21` (`GHSA-r5fr-rjxr-66jc`, `GHSA-xxjr-mmjv-4gpg`), which appears as the clean control in frozen `DEP-OSV-01-CLEAN`. Consistent with Phase 6 `evalRunner.ts` (`enableLiveOsvInEval: false`), frozen fixture regression runs use Sentinel’s deterministic offline advisory baseline so historical comparisons remain strictly apples-to-apples.

## 3. Forensic Analysis of `HO-05-DOMXSS-CLEAN` and `HO-06-REDIRECT-VULN`

### Case A: `HO-05-DOMXSS-CLEAN` — Real False Positive (Layer 2 / Layer 3 Architectural Split)
- **Exact Flow**: `src/client/utils/urlState.ts` reads `URLSearchParams(window.location.search).get("notice")`, passes it through `DOMPurify.sanitize(raw)`, and returns the sanitized string to `src/client/NoticeModal.tsx`, which renders `<section dangerouslySetInnerHTML={{ __html: safeHtml }} />`.
- **Why Phase 6 Failed**: Layer 3 cross-file taint analysis correctly traced `DOMPurify.sanitize()` across modules and emitted **0 findings**. However, Layer 2’s single-file AST rule `FE-XSS-DANGEROUS-HTML` only searched lexically within `NoticeModal.tsx` for `DOMPurify.sanitize` and unconditionally flagged the sink as a `Needs Review` DOM XSS finding.
- **Classification**: Confirmed **Real False Positive** (ground truth was accurate).
- **Principled Fix**: Extended Layer 3 (`layer3SourceToSink.ts`) to propagate a sound `provenHtmlSanitized` must-property across variables, control-flow merges (intersection across branches), and cross-file returns, emitting `provenSanitizedDomSinks` (`file:line`). `scanOrchestrator.ts` suppresses Layer 2’s heuristic `FE-XSS-DANGEROUS-HTML`/`FE-DOM-XSS` **only** at sink locations mathematically proven HTML-sanitized by Layer 3, preserving full detection on unsanitized props and cross-file tainted flows.
- **Permanent Regression Fixtures**: Added `P7-HO05-DOMXSS-CLEAN` and positive pair `P7-HO05-DOMXSS-VULN` to `synthetic-v3`.

### Case B: `HO-06-REDIRECT-VULN` — Real False Negative (Missing Control-Flow Branch Join)
- **Exact Flow**: `let destination = "/dashboard"; if (req.query.returnTo) { destination = String(req.query.returnTo); } return res.redirect(destination);`.
- **Why Phase 6 Failed**: `IfStatement` in `layer3SourceToSink.ts` cloned `curEnv` into `consEnv` and `altEnv`, propagated taint to `destination` inside `consEnv`, and then **discarded `consEnv` and `altEnv`** without merging non-exiting branch environments back into `curEnv`. The same architectural gap existed in `SwitchStatement` and `TryStatement`.
- **Classification**: Confirmed **Real False Negative** (genuine Open Redirect vulnerability, CWE-601).
- **Principled Fix**: Implemented a sound may-taint control-flow lattice join `mergeBranchEnvs(target, nonExitingBranches)` (union of tainted variables/properties across reachable non-exiting paths; intersection of `sanitizedFor` and `provenHtmlSanitized` proofs) and wired it into `IfStatement`, `SwitchStatement`, and `TryStatement` while preserving early-return guard propagation.
- **Permanent Regression Fixtures**: Added `P7-HO06-REDIRECT-VULN`, `P7-HO06-REDIRECT-CLEAN`, `P7-CF-SQLI-SWITCH-VULN/CLEAN`, and `P7-CF-CMDI-TRY-VULN/CLEAN` to `synthetic-v3`.

## 4. New Blind Held-Out Dataset (`heldout-v2`) Design and Results

`heldout-v2` comprises **32 independently authored multi-file JS/TS applications** (16 vulnerable, 16 clean controls) spanning Express/Node APIs, factory-function controllers, class services, barrel re-exports, async/await & Promise `.then()` chains, conditional branches, `switch` statements, React components, browser `postMessage` & `window.localStorage`, JWT verification, CORS middleware, `node-serialize`, `multer` uploads, and Sequelize raw SQL vs ORM/Array lookalikes.

| Metric | Phase 6 Engine on `heldout-v2` (Baseline) | Phase 7 Engine on `heldout-v2` (Final Blind) |
|---|---:|---:|
| True Positives (TP) | 10 | 14 |
| False Positives (FP) | 1 | 0 |
| True Negatives (TN) | 15 | 16 |
| False Negatives (FN) | 6 | 2 |
| Precision | 90.9% | 100.0% (14/14) |
| Recall | 62.5% | 87.5% (14/16) |
| F1 Score | 74.1% | 93.3% |
| Specificity | 93.8% | 100.0% (16/16) |

**Remaining Blind Failures (2) — Reported Honestly Without Post-Hoc Tuning**:
- `HO2-03-CMDI-BRANCH-VULN` (**FN**, expected `vulnerable`, Injection / Command Injection): Missed expected vulnerability (command-injection) in src/workers/gitCli.ts. Total findings produced: 0.
- `HO2-10-IDOR-INVOICE-VULN` (**FN**, expected `vulnerable`, Auth & Authz / Broken Object Level Authorization (IDOR)): Missed expected vulnerability (idor-bola) in src/routes/billing.ts. Total findings produced: 1.

## 5. Per-Rule Quality Evaluation

Full machine-readable per-rule metrics are stored in `evaluation/results/phase-7/rule-quality-report.json`. Across `synthetic-v3` + exposed `heldout-v1` (112 cases across 27 rule families):
- **Rules with sufficient ground truth (>=2 pos & >=2 neg)**: 9 (Phase 6) → **12** (Phase 7)
- **Rules with false positives**: 1 (Phase 6) → **0** (Phase 7)
- **Rules with missed positives**: 1 (Phase 6) → **0** (Phase 7)
- **Rules flagged with <2 negative controls**: 17 (Phase 6) → **14** (Phase 7)
- **Micro Precision / Recall / F1**: 100.0% / 100.0% / 100.0%

| Rule Family | Category | Pos (TP/FN) | Neg (TN/FP) | Precision | Recall | F1 | Evidence Quality | Avg ms | Flags |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `bola-idor` | Auth & Authz | 2 (2/0) | 3 (3/0) | 100.0% | 100.0% | 100.0% | 100% | 5.28 | clean |
| `client-controlled-sensitive-values` | Business & Data | 1 (1/0) | 1 (1/0) | 100.0% | 100.0% | 100.0% | 100% | 1.89 | insufficient_negative_tests, insufficient_positive_tests |
| `command-injection` | Injection | 4 (4/0) | 3 (3/0) | 100.0% | 100.0% | 100.0% | 100% | 2.68 | clean |
| `csrf-protection-missing` | API & Backend | 1 (1/0) | 1 (1/0) | 100.0% | 100.0% | 100.0% | 100% | 2.78 | insufficient_negative_tests, insufficient_positive_tests |
| `dom-xss` | Frontend | 6 (6/0) | 5 (5/0) | 100.0% | 100.0% | 100.0% | 100% | 2.47 | clean |
| `dynamic-code-execution` | Injection | 3 (3/0) | 2 (2/0) | 100.0% | 100.0% | 100.0% | 100% | 2.6 | clean |
| `excessive-api-data` | Business & Data | 1 (1/0) | 0 (0/0) | 100.0% | 100.0% | 100.0% | 100% | 1.48 | insufficient_negative_tests, insufficient_positive_tests |
| `insecure-cookie-flags` | Auth & Authz | 1 (1/0) | 1 (1/0) | 100.0% | 100.0% | 100.0% | 100% | 2.31 | insufficient_negative_tests, insufficient_positive_tests |
| `insecure-cors` | API & Backend | 2 (2/0) | 2 (2/0) | 100.0% | 100.0% | 100.0% | 100% | 1.85 | clean |
| `missing-security-headers` | API & Backend | 1 (1/0) | 1 (1/0) | 100.0% | 100.0% | 100.0% | 100% | 1.36 | insufficient_negative_tests, insufficient_positive_tests |
| `nosql-injection` | Injection | 3 (3/0) | 7 (7/0) | 100.0% | 100.0% | 100.0% | 100% | 3.21 | clean |
| `open-redirect` | Frontend | 4 (4/0) | 4 (4/0) | 100.0% | 100.0% | 100.0% | 100% | 2.03 | clean |
| `path-traversal` | API & Backend | 3 (3/0) | 2 (2/0) | 100.0% | 100.0% | 100.0% | 100% | 3.08 | clean |
| `postmessage-origin` | XSS & Client Security | 1 (1/0) | 1 (1/0) | 100.0% | 100.0% | 100.0% | 100% | 2.06 | insufficient_negative_tests, insufficient_positive_tests |
| `raw-error-exposure` | API & Backend | 1 (1/0) | 1 (1/0) | 100.0% | 100.0% | 100.0% | 100% | 1.92 | insufficient_negative_tests, insufficient_positive_tests, severity_mismatch |
| `reflected-xss` | Frontend | 1 (1/0) | 1 (1/0) | 100.0% | 100.0% | 100.0% | 100% | 1.85 | insufficient_negative_tests, insufficient_positive_tests |
| `secret-sec-db-conn` | Dependencies & Secrets | 0 (0/0) | 1 (1/0) | N/A | N/A | N/A | 0% | 0.63 | insufficient_negative_tests, insufficient_positive_tests |
| `secret-sec-private-key` | Dependencies & Secrets | 1 (1/0) | 0 (0/0) | 100.0% | 100.0% | 100.0% | 100% | 1.14 | insufficient_negative_tests, insufficient_positive_tests |
| `secret-sec-stripe-key` | Dependencies & Secrets | 1 (1/0) | 1 (1/0) | 100.0% | 100.0% | 100.0% | 100% | 1.17 | insufficient_negative_tests, insufficient_positive_tests |
| `sql-injection` | Injection | 7 (7/0) | 6 (6/0) | 100.0% | 100.0% | 100.0% | 100% | 3.22 | clean |
| `ssrf` | API & Backend | 3 (3/0) | 2 (2/0) | 100.0% | 100.0% | 100.0% | 100% | 2.7 | clean |
| `token-in-webstorage` | Frontend | 2 (2/0) | 2 (2/0) | 100.0% | 100.0% | 100.0% | 100% | 1.49 | clean |
| `unrestricted-file-upload` | API & Backend | 1 (1/0) | 2 (2/0) | 100.0% | 100.0% | 100.0% | 100% | 1.86 | insufficient_positive_tests |
| `unsafe-deserialization` | API & Backend | 1 (1/0) | 1 (1/0) | 100.0% | 100.0% | 100.0% | 100% | 1.91 | insufficient_negative_tests, insufficient_positive_tests |
| `vulnerable-dep-lodash` | Dependencies & Secrets | 1 (1/0) | 1 (1/0) | 100.0% | 100.0% | 100.0% | 100% | 1.05 | insufficient_negative_tests, insufficient_positive_tests |
| `weak-jwt-verification` | Auth & Authz | 4 (4/0) | 3 (3/0) | 100.0% | 100.0% | 100.0% | 100% | 2.27 | clean |
| `weak-password-hash` | Auth & Authz | 1 (1/0) | 1 (1/0) | 100.0% | 100.0% | 100.0% | 100% | 1.93 | insufficient_negative_tests, insufficient_positive_tests |

## 6. Detection and Data-Flow Improvements Implemented

1. **Control-Flow Branch Lattice Join (`layer3SourceToSink.ts`)**: Sound may-taint union and must-sanitizer intersection across `IfStatement`, `SwitchStatement`, and `TryStatement`, fixing conditional reassignment blind spots while preserving early-return guard narrowing.
2. **Cross-File HTML Sanitizer Proof (`layer3SourceToSink.ts`, `scanOrchestrator.ts`)**: Propagates `provenHtmlSanitized` across variables, branches, and inter-procedural returns, eliminating Layer 2 heuristic DOM XSS false positives on proven-sanitized sinks without weakening unsanitized detection.
3. **Async Promise Chains & URL Decoding (`layer3SourceToSink.ts`)**: Added taint propagation through `Promise.resolve(x)`, `.then((param) => ...)` callbacks (including destructured parameters), and `decodeURIComponent()` / `decodeURI()`.
4. **Factory-Function Returned Object Indexing (`taintGraph.ts`)**: Indexed `return { method(...) { ... } }` factory controller/service objects (`const ctrl = createController(db)`) for cross-file call-graph resolution.
5. **Browser & Backend AST Hardening (`layer2AstAnalyzer.ts`, `threatMappingRegistry.ts`)**: Added `FE-POSTMESSAGE-ORIGIN` (missing `event.origin` validation), fixed `FE-TOKEN-WEBSTORAGE` to recognize `window.localStorage`/`globalThis.localStorage`/`self.localStorage`, added `BE-JWT-ALG-NONE` (`jwt.verify` allowing `"none"`), and extended `BE-CORS-WILDCARD-CREDS` to detect `cors({ origin: true, credentials: true })`.

## 7. Independent Security Tool Comparison

Full tool availability, environment probe, and cross-tool schema are recorded in `evaluation/results/phase-7/external-tool-comparison.json`.

| Tool | Status in Local Environment | Binary / Version | Safe Local Setup Path |
|---|---|---|---|
| Semgrep (`semgrep`) | Unavailable | Not found in PATH or `evaluation/tools/bin/` | pip install semgrep (or run via WSL2 on Windows) |
| Gitleaks (`gitleaks`) | Unavailable | Not found in PATH or `evaluation/tools/bin/` | winget install Gitleaks.Gitleaks  (or place official binary in evaluation/tools/bin/) |
| OSV-Scanner (`osv-scanner`) | Unavailable | Not found in PATH or `evaluation/tools/bin/` | go install github.com/google/osv-scanner/cmd/osv-scanner@latest  (or GitHub Releases .exe in evaluation/tools/bin/) |
| Trivy (`trivy`) | Unavailable | Not found in PATH or `evaluation/tools/bin/` | winget install AquaSecurity.Trivy  (or scoop install trivy) |
| CodeQL CLI (`codeql`) | Unavailable | Not found in PATH or `evaluation/tools/bin/` | Download CodeQL bundle from https://github.com/github/codeql-action/releases |
| OWASP ZAP (`owasp-zap`) | Unavailable | Not found in PATH or `evaluation/tools/bin/` | winget install OWASP.ZAP  (or isolated container) |

- **Honest Disclosure**: All 6 external CLIs are unavailable in this sandboxed runtime (0/6 installed; no `pip3`, `go`, or `docker`). Per Phase 7 rules, Sentinel never silently downloaded unverified binaries or modified global system configuration. Adapters were upgraded to probe project-local `evaluation/tools/bin/` and `SENTINEL_EVAL_TOOLS_DIR`, normalize external findings into Sentinel categories while preserving original rule IDs, and run deterministic overlap comparison (`compareSentinelVsExternalTool`, verified via unit tests in `phase7Generalisation.test.ts`).

## 8. Expanded Real-World Repository Evaluation

Evaluated **27 real-world public GitHub repositories** at exact pinned commit SHAs (13 preserved from Phase 6 + 14 newly acquired under deterministic seed `20260707`), spanning **4849 analyzable files** and **309 unverified candidate findings** (no precision/recall claimed on unverified discovery repos; downloaded code was never executed and `npm install` was never run).

| Repository | Cohort | Commit SHA | Lang | Files | Parsed (OK/Fail) | Imports (Res/Unres) | Cross-File Flows | Budget Skips | Findings | Time (ms) |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| `OWASP/NodeGoat` | Phase 6 (13) | `c5cb68a708` | HTML | 86 | 44/0 | 32/0 | 6 | 0 | 18 | 676 |
| `juice-shop/juice-shop` | Phase 6 (13) | `c9f99228d9` | TypeScript | 800 | 508/27 | 1273/1 | 764 | 0 | 95 | 5537 |
| `fastify/aws-lambda-fastify` | Phase 6 (13) | `8297e169ef` | JavaScript | 20 | 13/0 | 9/0 | 0 | 0 | 1 | 103 |
| `nestjs/passport` | Phase 6 (13) | `49063f10c0` | TypeScript | 42 | 26/0 | 46/0 | 0 | 0 | 0 | 164 |
| `recruit-tech/location-state` | Phase 6 (13) | `14b24337e8` | TypeScript | 160 | 106/0 | 94/3 | 44 | 0 | 9 | 468 |
| `surveyjs/surveyjs-nextjs` | Phase 6 (13) | `895840c0f5` | TypeScript | 248 | 197/0 | 411/0 | 599 | 71 | 21 | 2001 |
| `fadhlaouir/mern-workshop` | Phase 6 (13) | `7655dd9be5` | JavaScript | 24 | 13/0 | 8/2 | 1 | 0 | 3 | 31 |
| `openviess/PyViCare` | Phase 6 (13) | `5e48411f73` | Python | 184 | 0/0 | 0/0 | 0 | 0 | 1 | 125 |
| `ankurdotio/testdog` | Phase 6 (13) | `33626c3688` | JavaScript | 64 | 57/0 | 121/0 | 73 | 0 | 11 | 511 |
| `tokenfunplus/cove` | Phase 6 (13) | `473519cfd7` | TypeScript | 696 | 337/0 | 1064/0 | 80 | 10294 | 23 | 3478 |
| `732124645/qiwu-vue-admin` | Phase 6 (13) | `fb4cf4abbf` | TypeScript | 800 | 741/0 | 2662/41 | 407 | 1549 | 12 | 3537 |
| `Kayange123/ecommerce-dashboard` | Phase 6 (13) | `4da54907a0` | TypeScript | 164 | 119/0 | 238/0 | 8 | 0 | 0 | 358 |
| `digininja/DVWA` | Phase 6 (13) | `502ac150ce` | PHP | 228 | 9/0 | 0/0 | 0 | 0 | 8 | 75 |
| `iamsrujal/nodejs-file-stucture-express` | Phase 7 (+) | `deb9665ae2` | JavaScript | 20 | 14/0 | 12/1 | 4 | 0 | 3 | 13 |
| `MacPaw/ai-sdk-typescript` | Phase 7 (+) | `ec731c4260` | TypeScript | 72 | 48/0 | 126/0 | 18 | 0 | 0 | 392 |
| `kitze/mobx-router` | Phase 7 (+) | `5a32d3f849` | TypeScript | 30 | 21/0 | 39/0 | 0 | 0 | 1 | 120 |
| `twlite/music-bot` | Phase 7 (+) | `7d60adfcbc` | TypeScript | 218 | 172/0 | 304/83 | 41 | 0 | 6 | 413 |
| `jeffersonRibeiro/react-nodejs-mongodb-crud` | Phase 7 (+) | `59e4e856d6` | JavaScript | 53 | 44/0 | 43/0 | 3 | 0 | 8 | 503 |
| `marq24/ha-fordconnect-query` | Phase 7 (+) | `dd8465a15c` | Python | 32 | 0/0 | 0/0 | 0 | 0 | 0 | 10 |
| `JawherKl/ai-models-integration` | Phase 7 (+) | `016ff75555` | JavaScript | 35 | 29/0 | 32/0 | 10 | 0 | 1 | 80 |
| `nestjs/drizzle` | Phase 7 (+) | `f9233bc734` | TypeScript | 48 | 32/0 | 58/0 | 23 | 0 | 2 | 249 |
| `douglasjunior/react-native-applifecycle` | Phase 7 (+) | `c18ffc27b0` | TypeScript | 63 | 19/0 | 8/0 | 0 | 0 | 0 | 45 |
| `eswar-7116/NexusChat` | Phase 7 (+) | `10630784c5` | JavaScript | 95 | 85/0 | 187/0 | 12 | 0 | 16 | 851 |
| `luqasz/librouteros` | Phase 7 (+) | `db45686031` | Python | 40 | 0/0 | 0/0 | 0 | 0 | 1 | 33 |
| `nagcas/TerraQuakeApi` | Phase 7 (+) | `a382c57c18` | JavaScript | 291 | 233/0 | 468/0 | 68 | 0 | 25 | 1913 |
| `halilozat/jarvis` | Phase 7 (+) | `c15a8f434b` | TypeScript | 302 | 254/0 | 725/4 | 274 | 10246 | 40 | 6113 |
| `VernSG/Komiku-Rest-Api` | Phase 7 (+) | `202ffb69ea` | JavaScript | 34 | 27/0 | 37/0 | 21 | 0 | 4 | 171 |

## 9. Analysis Completeness Reporting

Implemented structured `AnalysisCompleteness` (`shared/types.ts`, `server/engine/scanOrchestrator.ts`, `shared/reportBuilder.ts`) on every `ScanResult.coverage.analysisCompleteness` and exported JSON/HTML report. Every static scan explicitly sets `isCompleteAudit: false` and states exact parsed/failed file counts, resolved/unresolved local imports, functions analyzed, cross-file flows followed vs skipped due to budgets, unavailable engines, and unsupported language ecosystems.

Aggregate completeness across the 27-repository real-world evaluation corpus:
- **JS/TS files parsed successfully / parse failures**: 3148 / 27
- **Local/aliased imports resolved / unresolved**: 7997 / 135
- **Cross-file call flows followed / skipped due to budgets**: 2456 / 22160

## 10. Regression and Performance Comparison (Phase 6 vs Phase 7)

| Benchmark / Cohort | Phase 6 Verified | Phase 7 Final | Delta |
|---|---:|---:|---|
| `synthetic-v1` (52 supported) | TP=29, FP=0, FN=0 | TP=29, FP=0, FN=0 | 0 regressions |
| `synthetic-v2` (73 supported) | TP=39, FP=0, FN=0 | TP=39, FP=0, FN=0 | 0 regressions |
| `official-benchmarks-v1` (15 static) | 15/15 (100%) | 15/15 (100.0% (15/15)) | 0 regressions |
| Phase 6 13-Repo Cohort Files | 3516 | 3516 | Exact match |
| Phase 6 13-Repo Cohort Findings | 195 | 202 | +7 candidate findings (new Phase 7 rules + branch join) |
| Phase 6 13-Repo Cohort Latency | 26714 ms | 17064 ms | -9650 ms (-36.12%) |

## 11. Remaining Limitations and Unsupported Patterns

1. **Static-Only Scope**: Sentinel does not run dynamic exploit verification (DAST), runtime middleware inspection, live cloud IAM/TLS checks, or reverse-proxy header inspection.
2. **External CLI Scanners Unavailable in Current Runtime**: Semgrep, Gitleaks, OSV-Scanner, Trivy, CodeQL, and OWASP ZAP are not installed in this container; independent cross-tool validation on real-world repos requires running the Phase 7 evaluation suite on a local Windows/WSL2 host with those binaries in PATH or `evaluation/tools/bin/`.
3. **Bounded Cross-File Static Budgets**: Inter-procedural depth (default 6), dynamic dispatch (`obj[dynamicKey]()`), higher-order framework dependency injection (NestJS decorators, dynamic Express router composition), and `node_modules` internals remain bounded or outside static reach.
4. **Non-JS/TS Ecosystems**: Python, PHP, Go, Java, Ruby, and Rust files are transparently disclosed as unsupported in `AnalysisCompleteness.unsupportedCategories` and receive only config/secret/dependency checks.
5. **Blind `heldout-v2` Generalisation Gaps**: 2 case(s) failed on the unseen blind set (HO2-03-CMDI-BRANCH-VULN, HO2-10-IDOR-INVOICE-VULN) and are documented transparently for Phase 8 architectural work without retrofitting `heldout-v2`.

## 12. Prioritized Roadmap for Phase 8

1. **Install & Execute Independent Cross-Tool Validation on Local Windows/WSL2**: Place Gitleaks, Trivy, OSV-Scanner, and WSL2 Semgrep in `evaluation/tools/bin/` and run `compareSentinelVsExternalTool` across the pinned real-world corpus with manual ground-truth triage.
2. **Expand Negative Controls for Remaining Single-Fixture Rule Families**: Bring all remaining rule families with `<2` negative tests to `sufficientGroundTruth: true` (>=2 positive, >=2 negative).
3. **Address Any Blind `heldout-v2` Generalisation Gaps via New `heldout-v3`**: Retire `heldout-v2` to `exposed_validation` once investigated, convert findings into `synthetic-v4`, and author a fresh blind `heldout-v3` before Phase 8 tuning.
4. **Framework-Aware Inter-Procedural Resolution**: Support NestJS/Fastify/Next.js App Router dependency-injected handlers and Express mounted sub-router prefix stitching.
5. **Online/Offline OSV Advisory Caching**: Add an optional local OSV snapshot cache so offline evaluations still verify lockfile advisories reproducibly.
