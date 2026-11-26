# Sentinel Before/After Regression Report

- **Baseline Run**: `20261125-172755-baseline-clean` (seed: `20260401`)
- **Candidate Run**: `20261125-175123-after-improvements` (seed: `20260401`, same seed: YES)
- **Compared At**: 2026-11-25T17:53:10.664Z

## 1. Synthetic Corpus Delta
| Metric | Before | After | Delta |
|---|---|---|---|
| True Positives (TP) | — | — | **+5** |
| False Positives (FP) | — | — | **0** |
| True Negatives (TN) | — | — | **+4** |
| False Negatives (FN) | — | — | **-2** |
| Precision | 100.0% | 100.0% | — |
| Recall | 93.1% | 100.0% | — |
| F1 Score | 96.4% | 100.0% | — |

- **Newly Detected Fixtures**: FE-XSS-04-REFLECTED-SERVER-UNSUPPORTED, BIZ-DATA-01-VULN, REG-REDIRECT-01-VULN (new regression fixture), REG-SSRF-NEEDLE-01-VULN (new regression fixture), REG-JWS-DECODE-01-VULN (new regression fixture)
- **Newly Missed Fixtures (Regressions)**: None
- **Newly Introduced False Positives**: None
- **Eliminated False Positives**: None

## 2. Official Benchmark Delta
- **Benchmark TP Delta**: **+10**
- **Benchmark FN Delta**: **-10**
- **Newly Detected Benchmark Cases**: NG-REDIRECT-01, NG-SSRF-01, JS-SQLI-01, JS-NOSQLI-01, JS-PATH-01, JS-SSRF-01, JS-HASH-01, JS-JWT-01, JS-PRIVKEY-01, JS-REDIRECT-01
- **Newly Missed Benchmark Cases (Regressions)**: None

## 3. Repository-by-Repository Diff (Exact Same Commits)
| Repository | Same Commit SHA | Findings Before | Findings After | Delta | Duration Before (ms) | Duration After (ms) |
|---|---|---:|---:|---:|---:|---:|
| OWASP/NodeGoat | YES (`c5cb68a7`) | 15 | 15 | 0 | 3232 | 5407 |
| juice-shop/juice-shop | YES (`c9f99228`) | 60 | 91 | +31 | 2810 | 5006 |
| digininja/DVWA | YES (`502ac150`) | 8 | 8 | 0 | 108 | 83 |
| fastify/aws-lambda-fastify | YES (`8297e169`) | 1 | 1 | 0 | 310 | 239 |
| nestjs/passport | YES (`49063f10`) | 0 | 0 | 0 | 747 | 649 |
| recruit-tech/location-state | YES (`14b24337`) | 9 | 9 | 0 | 2123 | 1817 |
| surveyjs/surveyjs-nextjs | YES (`895840c0`) | 16 | 16 | 0 | 1632 | 1400 |
| fadhlaouir/mern-workshop | YES (`7655dd9b`) | 3 | 3 | 0 | 99 | 95 |
| openviess/PyViCare | YES (`5e48411f`) | 1 | 1 | 0 | 578 | 514 |
| ankurdotio/testdog | YES (`33626c36`) | 8 | 8 | 0 | 3107 | 3018 |
| tokenfunplus/cove | YES (`473519cf`) | 23 | 23 | 0 | 3917 | 3316 |
| 732124645/qiwu-vue-admin | YES (`fb4cf4ab`) | 7 | 12 | +5 | 6050 | 3349 |
| Kayange123/ecommerce-dashboard | YES (`4da54907`) | 0 | 0 | 0 | 442 | 447 |

## 4. Performance Delta
- Total Scan Duration Before: **25155 ms**
- Total Scan Duration After: **25340 ms**
- Delta: **+185 ms**
