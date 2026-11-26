# Sentinel Before/After Regression Report

- **Baseline Run**: `20261125-175123-after-improvements` (seed: `20260401`)
- **Candidate Run**: `20261125-185312-phase6-crossfile` (seed: `20260401`, same seed: YES)
- **Compared At**: 2026-11-25T18:55:20.934Z

## 1. Matched-Fixture Synthetic Comparison (Exact Same 59 Supported Cases, 2 Unsupported Excluded)
> **Integrity Notice**: Corpus size/label difference detected (baseline-only=0, candidate-only=14, changed-labels=0). Use matchedSyntheticDelta (59 identical supported cases) for apples-to-apples comparison.

| Metric | Before (Matched) | After (Matched) | Delta |
|---|---:|---:|---:|
| True Positives (TP) | 32 | 32 | **0** |
| False Positives (FP) | 0 | 0 | **0** |
| True Negatives (TN) | 27 | 27 | **0** |
| False Negatives (FN) | 0 | 0 | **0** |
| Precision | 100.0% | 100.0% | — |
| Recall | 100.0% | 100.0% | — |
| F1 Score | 100.0% | 100.0% | — |
| Specificity | 100.0% | 100.0% | — |

- **Matched Newly Detected**: None
- **Matched Regressions (Newly Missed)**: None
- **Matched Newly Introduced FPs**: None
- **Matched Eliminated FPs**: None
- **Candidate-Only Added Fixtures (14)**: XF-DAO-NOSQL-01-VULN, XF-CHAIN-SQLI-01-VULN, XF-IMPORT-SOURCE-01-VULN, XF-DESTRUCTURE-01-VULN, XF-IDOR-CROSSFILE-01-VULN, XF-HELPER-QUERY-01-VULN, XF-ALIAS-TS-01-VULN, XF-IDOR-OWNERSHIP-OTHERFILE-01-CLEAN, XF-SQL-ORM-CROSSFILE-01-CLEAN, XF-SANITIZED-CROSSFILE-01-CLEAN, XF-DEAD-UNREACHABLE-01-CLEAN, XF-UNRELATED-DATA-01-CLEAN, XF-DYNAMIC-UNRESOLVED-01-CLEAN, XF-IDOR-OWN-SESSION-01-CLEAN
- **Baseline-Only Removed Fixtures (0)**: None

## 2. Unmatched Full-Corpus Totals (Informational Only When Corpus Sizes Differ)
| Metric | Before | After | Delta |
|---|---|---|---|
| True Positives (TP) | — | — | **+7** |
| False Positives (FP) | — | — | **0** |
| True Negatives (TN) | — | — | **+7** |
| False Negatives (FN) | — | — | **0** |
| Precision | 100.0% | 100.0% | — |
| Recall | 100.0% | 100.0% | — |
| F1 Score | 100.0% | 100.0% | — |

## 3. Official Benchmark Delta
- **Benchmark TP Delta**: **-3**
- **Benchmark FN Delta**: **+3**
- **Newly Detected Benchmark Cases**: NG-NOSQLI-01
- **Newly Missed Benchmark Cases (Regressions)**: JS-SQLI-01, JS-PATH-01, JS-SSRF-01, JS-REDIRECT-01

## 4. Repository-by-Repository Diff (Exact Same Commits)
| Repository | Same Commit SHA | Findings Before | Findings After | Delta | Duration Before (ms) | Duration After (ms) |
|---|---|---:|---:|---:|---:|---:|
| OWASP/NodeGoat | YES (`c5cb68a7`) | 15 | 17 | +2 | 5407 | 4162 |
| juice-shop/juice-shop | YES (`c9f99228`) | 91 | 73 | -18 | 5006 | 3722 |
| digininja/DVWA | YES (`502ac150`) | 8 | 8 | 0 | 83 | 118 |
| fastify/aws-lambda-fastify | YES (`8297e169`) | 1 | 1 | 0 | 239 | 307 |
| nestjs/passport | YES (`49063f10`) | 0 | 0 | 0 | 649 | 797 |
| recruit-tech/location-state | YES (`14b24337`) | 9 | 9 | 0 | 1817 | 1840 |
| surveyjs/surveyjs-nextjs | YES (`895840c0`) | 16 | 16 | 0 | 1400 | 1372 |
| fadhlaouir/mern-workshop | YES (`7655dd9b`) | 3 | 3 | 0 | 95 | 91 |
| openviess/PyViCare | YES (`5e48411f`) | 1 | 1 | 0 | 514 | 498 |
| ankurdotio/testdog | YES (`33626c36`) | 8 | 3 | -5 | 3018 | 2543 |
| tokenfunplus/cove | YES (`473519cf`) | 23 | 23 | 0 | 3316 | 2785 |
| 732124645/qiwu-vue-admin | YES (`fb4cf4ab`) | 12 | 11 | -1 | 3349 | 2650 |
| Kayange123/ecommerce-dashboard | YES (`4da54907`) | 0 | 0 | 0 | 447 | 405 |

## 4. Performance Delta
- Total Scan Duration Before: **25340 ms**
- Total Scan Duration After: **21290 ms**
- Delta: **-4050 ms**
