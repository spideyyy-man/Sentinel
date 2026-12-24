# Why Sentinel does not find 100% (Python)

**Both benchmark sets are now tuned-on for Python.** The ground truth and target source of set 1 and set 2 were read while
making the changes below, so the "after" figures measure whether the causes were fixed. They do not estimate recall on
unseen code. A new held-out set is needed for that.

## Scores

Labelled entries including triage additions, Python projects only.

| Set | Recall before | Recall after | Precision before | Precision after | False positives before / after |
|---|---|---|---|---|---|
| 1 | 50% (29/58) | 76% (44/58) | 89% (32/36) | 93% (54/58) | 4 / 4 |
| 2 | 31% (37/121) | 59% (72/122) | 88% (43/49) | 93% (82/88) | 6 / 6 |

"Before" is the last run without these changes. Set 2 gained one labelled entry (`add-py-001`, exception text returned in an
HTTP error). Location aliases were added where Sentinel reports the same defect on a different line from the label
(VAmPI-07, VAmPI-10, vulpy-04, vulpy-21). Those aliases and labels are judgement calls and are listed in the `triage.json` files.

## Causes of the baseline misses

The baseline missed 113 labelled entries (29 in set 1, 84 in set 2). 49 are now found and 64 are not.

### Fixed in the engine

| Cause | Misses | What changed |
|---|---|---|
| No rule, although the data needed was already parsed | 27 | Password returned in a response, plaintext password storage and comparison, privilege field taken from the request body, environment fallbacks for secrets and debug, weak randomness, unauthenticated destructive operations, unsigned cookie sessions, nested-repetition patterns, operator injection, permissive CORS, autoescape disabled |
| Construct lost while following data | 8 | Module-level lambdas, request models skipped because their name contained "Request", imports inside `try`, module-level constants |
| Flow reported inside a helper and not at the call that passes input to it | 6 | One-level sink-wrapper summaries |
| Entry points declared in an API description and not by decorators | 5 | OpenAPI/Swagger `operationId` handlers are routes |
| Imports relative to a source root not resolved | 2 | Absolute imports are resolved against ancestor folders. This also connects the rest of such a project |
| Not an engine change: an existing finding now matched through a location alias (VAmPI-07) | 1 | `triage.json` |

### Still missed

| Cause | Count | Can static analysis fix it? |
|---|---|---|
| Needs intent or business rules: who may read, edit or grant what; which data is private | 25 | Not reliably. The code is well formed. Whether "any user may list all orders" is a defect depends on the product. A policy file supplied by the owner could close some of these |
| A control is absent: CSRF, resource limits, password policy | 11 | Only as advisories. Absence has many legitimate implementations (proxy, gateway, middleware), so a rule would report most safe code |
| A rule or deeper data flow is missing | 16 | Yes, in principle. See below |
| Script in templates or HTML strings | 6 | Yes, but it needs the JavaScript analyser to run on embedded script. Not Python engine work |
| Behaviour set by framework or deployment configuration (token lifetime, query batching, IDE endpoint) | 3 | Partly. Each needs knowledge of one library's defaults, and the effective value can differ at run time |
| File type not analysed (committed private key) | 1 | Yes, outside the Python engine |
| Ground truth questionable (`vulnapi-001` reflects into a JSON response; `dvga-007` is command injection labelled SSRF) | 2 | Not applicable |

Feasible and not done:

- Second-order flow, where input is stored and rendered or used later (DSVW-11, dvga-016).
- Response-shape rules: JSONP callback, hand-written `Set-Cookie` header (DSVW-18, DSVW-20, add-001).
- Sinks and patterns not modelled: glob pattern from a header, short or predictable identifiers and codes (vulpy-06, dvga-029, restaurant-020, restaurant-025).
- Sensitive values written to output or tracebacks returned through custom error formatting (restaurant-021, dvga-011).
- Django authentication and password storage written by hand (djangogoat-007, djangogoat-008, dvga-015).
- XML parser option combination not yet handled (DSVW-07).
- A password literal inside SQL text (vulnapi-011).

## Challenge corpus

- `r1-087` (SQL built by a helper): detected, no longer marked `knownMiss`.
- `r2-062` (record read by id without an ownership check): needs to know that projects belong to users. Intent.
- `r2-081` (task argument used as a URL): whether a queue argument is attacker controlled depends on who can enqueue. Runtime trust boundary.

## False positives that remain

- Constant-only SQL built by string formatting (Vulnerable-API `custom_db.py`).
- Cookie-clearing calls reported as cookies without flags (vulpy).
- A script whose purpose is to print what it recovered (vulpy `httpbrute.py`).
- Secret-name heuristics on a masking expression and on non-secret values. The `SEC-HARDCODED-CREDENTIAL` cases belong to the cross-language rules.
- Seed data generated with `random`.

## Why 100% is not the target

A static scanner sees source text. It does not see who is meant to access what, what runs in front of the application, or
the effective configuration. The first of those is the largest remaining cause. Raising recall by reporting every route or
every missing control would cost the precision that makes the findings worth reading.
