# Sentinel Before/After Regression Report

- **Baseline Run**: `20261125-175123-after-improvements` (seed: `20260401`)
- **Candidate Run**: `20261125-190327-phase6-verified` (seed: `20260401`, same seed: YES)
- **Compared At**: 2026-11-25T19:05:15.835Z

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
- **Benchmark TP Delta**: **+2**
- **Benchmark FN Delta**: **-2**
- **Newly Detected Benchmark Cases**: NG-NOSQLI-01, NG-IDOR-01
- **Newly Missed Benchmark Cases (Regressions)**: None

## 4. Repository-by-Repository Diff (Exact Same Commits)
| Repository | Same Commit SHA | Findings Before | Findings After | Delta | Duration Before (ms) | Duration After (ms) |
|---|---|---:|---:|---:|---:|---:|
| OWASP/NodeGoat | YES (`c5cb68a7`) | 15 | 18 | +3 | 5407 | 5215 |
| juice-shop/juice-shop | YES (`c9f99228`) | 91 | 95 | +4 | 5006 | 4774 |
| digininja/DVWA | YES (`502ac150`) | 8 | 8 | 0 | 83 | 116 |
| fastify/aws-lambda-fastify | YES (`8297e169`) | 1 | 1 | 0 | 239 | 270 |
| nestjs/passport | YES (`49063f10`) | 0 | 0 | 0 | 649 | 716 |
| recruit-tech/location-state | YES (`14b24337`) | 9 | 9 | 0 | 1817 | 2311 |
| surveyjs/surveyjs-nextjs | YES (`895840c0`) | 16 | 16 | 0 | 1400 | 1848 |
| fadhlaouir/mern-workshop | YES (`7655dd9b`) | 3 | 3 | 0 | 95 | 89 |
| openviess/PyViCare | YES (`5e48411f`) | 1 | 1 | 0 | 514 | 509 |
| ankurdotio/testdog | YES (`33626c36`) | 8 | 9 | +1 | 3018 | 3174 |
| tokenfunplus/cove | YES (`473519cf`) | 23 | 23 | 0 | 3316 | 3432 |
| 732124645/qiwu-vue-admin | YES (`fb4cf4ab`) | 12 | 12 | 0 | 3349 | 3805 |
| Kayange123/ecommerce-dashboard | YES (`4da54907`) | 0 | 0 | 0 | 447 | 455 |

## 4. Performance Delta
- Total Scan Duration Before: **25340 ms**
- Total Scan Duration After: **26714 ms**
- Delta: **+1374 ms**
