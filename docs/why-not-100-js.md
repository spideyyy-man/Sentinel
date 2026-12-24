# Why Sentinel does not reach 100% on JavaScript and TypeScript

**Both benchmark sets are now tuned-on for JavaScript and TypeScript.** The misses and false
positives below were read, including ground truth and target source, and the engine was changed in
response. The "after" figures show that the changes work on these projects. They are not held-out
evidence and say nothing reliable about unseen code. A new, unread set is needed for that.

## Scores (CI, `clean-release-validation.yml`)

| JS/TS | Recall, pre-registered | Recall, with additions | Precision | False positives |
|---|---|---|---|---|
| Set 1 before | 48% (75/155) | 53% (93/174) | 92% (133/144) | 11 |
| Set 1 after | 52% (80/155) | 57% (99/174) | 93% (139/149) | 10 |
| Set 2 before | 28% (119/422) | 31% (139/445) | 84% (199/238) | 39 |
| Set 2 after | 49% (208/422) | 52% (231/445) | 98% (333/340) | 7 |

Precision leaves out findings nobody has labelled yet. The new run has a few of those; they were
not added to `triage.json`, so they neither help nor hurt the figures above.

## Causes fixed in the engine

| Cause | What changed |
|---|---|
| Response not recognised | NestJS return values and exception bodies are treated as responses. |
| Code not indexed | Functions declared inside top-level `if` and `try` blocks are part of the module graph. SQLite handle methods are SQL sinks. |
| Taint lost at a construct | `push`/`unshift`, `forEach`/`map` callbacks, `JSON.parse`, `Buffer.from`, `Object.assign`, more string and array methods, `join`/`resolve` imported from `path`. |
| Source not modelled | graphql-js `resolve(parent, args)`. |
| Sink written another way | Aliased HTTP clients, `res.location`, HTML built by concatenation in `res.send`, `new RegExp` across calls, CORS options held in a variable. |
| No rule, or too narrow | Token without expiry, session fixation, cleartext or fast-hashed passwords, password in a GET query, session cookie flags, Nunjucks `\|safe`, unguarded admin reads. |
| False positives | Token-authenticated APIs flagged for CSRF, Fastify `reply.send(error)`, `$eq`/`$search` values, cleared cookies, browser files read as server code, user-record names leaking between handlers. |

## What is still missed: 289 entries (set 1: 75, set 2: 214)

Causes were assigned from each entry's class and location, with named exceptions. They were not
proved one by one, so treat the counts as close, not exact.

| Cause | Set 1 | Set 2 | Total | Can static analysis fix it? |
|---|---|---|---|---|
| Needs intent or business rules | 16 | 81 | 97 | Mostly not |
| Needs to know which data is sensitive | 13 | 51 | 64 | Partly |
| No rule, or the rule is too narrow | 28 | 43 | 71 | Largely yes |
| Dataflow not followed | 10 | 23 | 33 | Largely yes |
| Ground truth questionable | 7 | 10 | 17 | Should not |
| Configuration and infrastructure | 0 | 6 | 6 | Not by a JS/TS analyzer |
| File never read | 1 | 0 | 1 | Yes |

**Intent and business rules** (access control, ownership, mass assignment, client-supplied prices,
authentication design, state-changing GET, account enumeration). The code does what it says. Whether
user A may read record B, or whether a price may come from the client, is not written in the source.
A tool can point at routes with no check, and Sentinel does; it cannot know the policy.

**Sensitive data** (logging and over-broad responses). A log call or a returned row is only a flaw
if the value is private. Names help for passwords and tokens; they do not for "this query returns
other people's orders" or a column list inside SQL text.

**Rules** (secrets in unusual shapes, cleartext storage, debug switches, CSRF and session variants,
JWT header handling, weak randomness, ReDoS, XXE, XPath, LDAP, XML building, `postMessage`, timing,
uploads). Each is writable. Several need library-specific knowledge, and one or two entries per rule
on a tuned set is how a scanner overfits, so they were left.

**Dataflow** (stored data read back from a database, client-side DOM flows, values passed through
request objects or service layers, upload file names from parsers). Stored flows need a model of
what was written to each column or document field, which static analysis can only approximate.

**Questionable ground truth**: SQL built from ids already converted by `parseInt`, query-executor
methods and seed functions with no caller, and a JSON response counted as cross-site scripting.
Reporting these would raise the score and add noise on real projects.

**Configuration**: compose ports, Redis without a password, Dockerfile and nginx settings, secrets
in comments and shell scripts.

**File never read**: `.dust` templates are not ingested.

## Why 100% is not the target

Roughly 160 of the 289 remaining misses depend on policy or data sensitivity. A scanner that
"finds" them without that knowledge has to flag every route and every log line.

## Challenge corpus

All planted flaws are found. The one remaining false alarm,
`path.basename()`-only containment reported as unverified, is a deliberate policy that
`server/engine/phase2.test.ts` asserts (`basename("..")` is still `..`).
