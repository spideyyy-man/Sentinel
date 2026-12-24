# JavaScript / TypeScript test grid

`evaluation/grid/` composes small programs from independent choices, so the expected result follows from the choices
rather than from a hand-written label. CI job `Grid (JS/TS)`; dispatch with `only=grid` to run it alone.

| Dimension | Values |
|---|---|
| Vulnerability (taint) | SQL, NoSQL, command, code, path, SSRF, XSS, redirect, deserialization, XXE, XPath, LDAP, RegExp |
| Source | Express, Fastify, Koa, NestJS, Next.js, GraphQL, WebSocket, queue; environment and config file (expected quiet) |
| Propagation | 31: direct, variables, destructure, spread, strings, helpers, imports, classes, callbacks, promises, arrays, maps, loops, branches |
| Protection | none, a correct guard or sanitizer, a partial or fake one |
| Other classes | authorization, CSRF, JWT, cookies, session, logging, mass assignment, prototype pollution, upload, CORS, secrets, password hashing, randomness, ciphers, TLS, error exposure |

Names are random and seeded. CI runs seed 1 and seed 7 (different names and sink/guard rotation).

## Results

| Round | Cells | Pass | Vulnerable found | Safe quiet |
|---|---|---|---|---|
| 1 (engine unchanged) | 9488 | 65.7% | 3916 / 6100 | 2319 / 3388 |
| 2 | 9425 | 96.9% | 6032 / 6100 | 3097 / 3325 |
| 3 | 9425 | 99.9% | 6044 / 6044 | 3370 / 3381 |
| 4 (seeds 1 and 7) | 9425 | 100% | 6044 / 6044 | 3381 / 3381 |

The denominators moved because some expectations in the grid were wrong and were corrected: GraphQL arguments are typed
by the schema, so operator injection through them is not expected; compiling or deserializing operator-controlled text
is not expected to be quiet, so those cells were removed; the NestJS "safe" delete now checks ownership.

Final run (all jobs passed): https://github.com/spideyyy-man/Sentinel/actions/runs/51613537045

**100% is not an accuracy figure.** The engine was changed against this grid. It shows that these shapes work, and it
catches regressions.

## Causes fixed

| Cause | Change |
|---|---|
| Source not modelled | WebSocket, broker and job handlers. |
| No rule | XPath, LDAP filters, broken ciphers, literal JWT key, `_.set` with a request path. |
| Guard not understood | Membership in a literal list (any name), anchored patterns, `Number`, origin and host checks, checks made directly on `req.x.y`, `require('path').sep` prefixes, escaping for XPath and LDAP. |
| Flow lost | Function literals passed to project functions, local `Map`, `new Function(...)(x)`. |
| Sink not recognised | `ctx.body`, HTML `Response`, Fastify reply chains, `NextResponse.redirect`. |
| Pattern rule ignored dataflow | Code, deserialization, XXE and RegExp pattern findings are dropped where dataflow proves the value harmless. |

## False alarms on maintained code

| Cause | Change |
|---|---|
| Authorization demanded of an app that has no users | An app (with what it imports) that never identifies a caller gets no missing-authorization or BOLA finding. |
| `.env` reported without a secret | Needs a secret-looking value, and reports that line. |
| Any MD5 or SHA-1 | Needs a credential or token nearby. |
| Other | Documentation AWS keys, a service method named `query`, a catalogue `price`, a stored boolean flag, sign-up routes, the JWT fallback line. |

## Benchmarks

Read before the changes and fixed against, so **set 3 is no longer held out for JavaScript and TypeScript.**
Triaged findings only; a few are unlabelled.

| Sentinel | Before: recall / precision / FP | After |
|---|---|---|
| Set 1, both languages (dev run) | 62% / 93% / 14 | 63% / 93% / 15 |
| Set 2, both languages (dev run) | 53% / 97% / 13 | 53% / 97% / 12 |
| Set 3, JS/TS (published) | 27% / 80% / 18 | 27% / 99% / 1 |

Recall includes later additions to the ground truth. False positives on maintained code in set 3 (both languages) are
13 after; Python rules were not touched here. One Python project entry in set 2 no longer matches: the committed
`.env` is now reported at the secret's line, while the entry names line 1.

## What still fails or is not covered

- The missing-CSRF and security-header findings on apps without cookie state remain (CWE-693, not scored).
- One set 3 route that loads a record by id in a sample without sign-in is still reported.
- An app with no sign-in of any kind now gets no authorization finding, even if it should have had one.
- A weak hash is reported only when a credential or token is named within a few lines.
- XXE behind project wrappers, stored (database round-trip) flows, `postMessage`, timing and business-logic flaws.
  See `why-not-100-js.md`.
- The grid holds one or two files per case; it says little about large projects.
