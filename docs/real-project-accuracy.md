# Accuracy on real projects

The 100% precision/recall of the fixture sets says little about real code. This is a first
measurement on public projects, and the fixes it led to.

## Method

The `real-project-accuracy` job in `.github/workflows/clean-release-validation.yml` (manual dispatch)
shallow-fetches each project at a pinned commit, runs `sentinel review` on it (offline, default limits)
and uploads the markdown, SARIF and baseline files. Nothing fetched is installed or executed.

| Project | Commit | Role |
|---|---|---|
| OWASP/NodeGoat | `c5cb68a` | deliberately vulnerable, Express/MongoDB |
| appsecco/dvna | `9ba473a` | deliberately vulnerable, Express/SQL |
| we45/Vulnerable-Flask-App | `b6a4f97` | deliberately vulnerable, Flask |
| nVisium/django.nV | `a48901f` | deliberately vulnerable, Django |
| anxolerd/dvpwa | `4a8f4a4` | deliberately vulnerable, aiohttp |
| expressjs/express | `43fca52` | maintained library (false positives) |
| psf/requests | `76dfda3` | maintained library (false positives) |

Each finding was labelled by reading the flagged source (one person-equivalent pass, no second reviewer):

- **TP**: the reported weakness is there.
- **Debatable**: factually there but of doubtful value (login/logout CSRF, missing headers or lockfile
  in a library's examples, product edit without an ownership model). Excluded from precision.
- **FP**: not a weakness in this project.

Runs: before https://github.com/spideyyy-man/Sentinel/actions/runs/51512670317,
after https://github.com/spideyyy-man/Sentinel/actions/runs/51514058217.

## Findings

| Project | Before: total / TP / debatable / FP | After: total / TP / debatable / FP |
|---|---|---|
| NodeGoat | 18 / 16 / 0 / 2 | 19 / 17 / 0 / 2 |
| DVNA | 14 / 13 / 1 / 0 | 15 / 14 / 1 / 0 |
| Vulnerable-Flask-App | 11 / 8 / 0 / 3 | 8 / 8 / 0 / 0 |
| django.nV | 14 / 8 / 0 / 6 | 8 / 8 / 0 / 0 |
| dvpwa | 4 / 1 / 0 / 3 | 2 / 2 / 0 / 0 |
| express | 20 / 0 / 4 / 16 | 12 / 0 / 4 / 8 |
| requests | 0 (scan incomplete) | 0 (scan incomplete) |
| **All** | **81 / 46 / 5 / 30** | **64 / 49 / 5 / 10** |

Precision, TP / (TP + FP): **61% before, 83% after**. False positives at Medium or above: 30 before,
5 after (the other 5 are computed `require()` calls, now Low).

**The "after" numbers are in-sample**: the fixes were made against these same projects. They show the
noise is gone here, not what precision to expect on a new project. That needs a held-out set.

## Misses

Recall was checked against a hand-made list of weaknesses seen while reading. It is not an exhaustive
inventory, so real recall is probably lower.

| Project | Found (after) | Missed |
|---|---|---|
| NodeGoat | eval, `$where`*, operator injection, IDOR, SSRF, open redirect, CSRF, headers (8) | stored XSS via swig `autoescape: false`, ReDoS in the routing-number regex, plaintext passwords, session fixation, hard-coded cookie/crypto secrets, admin routes without authorization (6) |
| DVNA | SQLi, command injection, deserialization, open redirect, IDOR, CSRF, session secret, XXE* (8) | EJS `<%- %>` XSS, `mathjs.eval` of input, reset token = MD5 of login, user list API without role check (4) |
| Flask | SQLi, SSTI, `yaml.load`, unverified JWT, MD5, IDOR, secret (7) | SSTI through the SQL error page, IDOR on `/fetch/customer` (2) |
| django.nV | SQLi, command injection, two `\|safe` XSS, open redirect, secret, DEBUG, cookie flag (8) | `\|safe` XSS in search, task details and tutorial base templates, MD5 password hasher, pickle session serializer, `csrf_exempt`, IDOR on download/profile (7) |
| dvpwa | SQLi* (1) | `autoescape=False` XSS, MD5 passwords, CSRF middleware commented out, `httponly=False`, `debug=True` (5) |
| **All** | **32** | **24** |

`*` = added by this change. Listed recall: **29/56 (52%) before, 32/56 (57%) after**.

## Fixed

Each has a minimal synthetic test in `evaluation/tests/realProjectAccuracy.test.ts`.

| Problem | Change |
|---|---|
| 12 findings inside third-party library files (jQuery, Materialize, Closure loader and similar) | Layer 2 skips files that are minified (average line over 200 characters) or open with a versioned licence banner |
| 7 CSRF findings on routes mounted by tests | CSRF rules ignore routes in test files |
| 5 computed `require()` calls ranked Medium | Low unless request input reaches it directly |
| `redirect('/user/' + id)` reported as open redirect | A literal `/segment` prefix is treated as same-origin |
| Missed: `$where` string built in a helper function | Reported unless every interpolation is numeric |
| Missed: libxmljs `noent: true` | New `BE-XXE` detection |
| Missed: aiohttp request data (the dvpwa SQL injection) | `request.post()`, `match_info`, `query` are sources and entry points |

Trade-off of the first fix: first-party code that looks like a library build is not checked by Layer 2
rules. Secret, dependency and taint analysis still read those files.

## Template follow-up

`.ejs` files are now ingested and `<%- %>` output of a variable is reported; Django `|safe` is now caught
on model attributes, `{% for k, v %}` pairs and URL attributes. Run:
https://github.com/spideyyy-man/Sentinel/actions/runs/51520294665.

| Project | total / TP / debatable / FP | Change |
|---|---|---|
| DVNA | 20 / 19 / 1 / 0 | five `<%- %>` outputs in the product list |
| django.nV | 12 / 12 / 0 / 0 | four more `\|safe` outputs |
| express | 13 / 0 / 4 / 9 | `<%- message %>` in an example, markup built by the server |
| **All** | **74 / 58 / 5 / 11** | precision 84% (in-sample, as above) |

Listed recall is **36/56 (64%)**: the DVNA EJS XSS and the three django.nV `|safe` misses above are found.

The `<%- %>` and untraced `|safe` results are Medium "Needs Review": the value's origin is not traced from
the route into the template.

## Still open, by value

1. Template autoescaping disabled in Node (swig) and `aiohttp_jinja2` is not reported.
2. Django settings gaps: weak password hasher, pickle serializer.
3. `requests` ends as "incomplete" (Python engine partial) without the report saying why.
4. Express example apps still draw CSRF/IDOR findings: cookie authentication is judged per repository,
   not per application.

## Not triaged

- Reachability of the five dependency advisories in NodeGoat (counted TP on version match only).
- Exploitability: nothing was run; all labels come from reading source.
- No full vulnerability inventory of any project; no review of files without findings beyond the main
  application code.
- `--online` advisory lookup, and any language other than JS/TS and Python.
- Only seven projects, mostly small teaching apps. Production codebases may behave differently.
