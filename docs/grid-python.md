# Python case grid

`evaluation/grid/python/` builds small programs from independent dimensions and checks that a finding of the expected
class appears exactly when it should. The expected result follows from the dimensions, and identifiers are random
(seeded), so no rule can key on a name.

| Dimension | Values |
|---|---|
| Vulnerability class | SQL, command, path, SSRF, redirect, XSS, code execution, deserialisation, SSTI, XPath, LDAP, NoSQL, XXE |
| Input source | Flask, Django, DRF, FastAPI (parameter and request), aiohttp, Tornado, stdlib server, Celery, GraphQL, environment (safe) |
| Propagation | about 60 constructs: direct, formatting, helpers, imports, classes, containers, loops, closures, lambdas, `match`, `**kwargs`, shared module state |
| Protection | none, an effective guard or sanitiser, a fake or partial one |
| Policy cases | authorization, mass assignment, CSRF, JWT, cookies, logging, upload, CORS, templates, secrets, crypto, random, ReDoS, TLS, debug, error detail |

Taint cells are judged on the Python adapter; policy cells on the whole scan pipeline. Workflow: `Python grid`
(three seeds, fails below 99.5%). A sample of the grid also runs in `npm test`.

## Rounds

| Round | Cells | Pass | Change |
|---|---|---|---|
| 1 | 3873 (seed 1) | 77.3% | first measurement |
| 2 | 3675 | 98.8% | comparisons evaluated, constant-collection guards, queued tasks, more sinks, XXE uses traced values, policy rules |
| 3 | 3675 | 99.9% | redirect and HMAC guards, authorization helpers, echoed origin, ReDoS shapes |
| 4 | 11042 (seeds 1-3) | 99.9% | three seeds |
| 5 | 14464 | 91.7% | 23 new propagation constructs added |
| 6-7 | 14464 | 99.1-99.2% | lambdas, closures, `**kwargs`, `match` captures, inherited methods, JSON round trips |
| 8 | 14464 | 99.9% | an empty dict is no longer treated as a constant table |

Log injection was dropped from the grid after round 1: reporting every logged request value would add much noise on
real code. It is not detected.

## What still fails in the grid

- `@csrf_exempt` on a state-changing Django view and Tornado `xsrf_cookies=False`: CSRF rules are cross-language and
  were not changed here.
- SQL built from environment values through some constructs is still reported by the syntactic "SQL built by
  formatting" rule, as is a lookup-table value passed to a sink in another function.

The grid measures the constructs it composes. Its pass rate is a regression figure, not accuracy on real code; see
[benchmark.md](benchmark.md) for that. Set 3 is no longer untuned for Python, because false positives found on it were
fixed here.

## Effect on the benchmark

Python rows, same scoring as [benchmark.md](benchmark.md), before this work and after it
([run](https://github.com/spideyyy-man/Sentinel/actions/runs/51620995568), all jobs passed).

| Set | Precision before | Precision after | Recall before | Recall after |
|---|---|---|---|---|
| 1 | 93% (54/58) | 96% (55/57) | 76% (44/58) | 78% (45/58) |
| 2 | 93% (82/88) | 93% (82/88) | 59% (72/122) | 59% (72/122) |
| 3 | 62% (47/76) | 80% (47/59) | 34% (42/122) | 34% (42/122) |

CodeQL's Python precision on set 3 is 88% (30/34). False positives still open in Python files of set 3: flasky's
blueprint-wide authentication (3) and its test-only CSRF setting, example passwords in validation messages (3, a
cross-language rule), vuln-shop ownership (2), and one each for a column list built from allowed keys (ThreatByte),
random values used for fake data, and a hashing finding reported at the call site.
