# Held-out benchmark: Sentinel against free scanners

Two sets of projects, scored with one rule. **Set 2 is the measurement of the current rules. Set 1 is contaminated:**
Sentinel's rules were written from the classes it missed there, so its set-1 numbers overstate what it does on new code.

**Summary (set 2).** Over both languages Sentinel found more of the listed issues than any other tool measured (23%
against 14% for CodeQL `security-extended`) with higher precision (80% against 75%). It still missed 77%. It reported
more false positives than CodeQL's default suite (47 against 32), CodeQL was more precise on Python (94% against 87%),
and other tools found more on several projects and classes (listed below). The same rules score 52% recall on set 1,
so most of the set-1 result did not carry over to new code. Commercial and LLM-based reviewers were not measured.

**Note on later Python work.** The Python results of both sets have since been used to change the engine, so neither set measures unseen Python code any more. See [why-not-100.md](why-not-100.md).

## Set 2: current rules, projects not seen before

12 deliberately vulnerable applications and 5 maintained projects, none used in set 1, in
`docs/real-project-accuracy.md` or in the evaluation datasets. The ground truth was committed (`535cb82`) before any
tool was run on them. [Workflow run](https://github.com/spideyyy-man/Sentinel/actions/runs/51529443820).

### JavaScript / TypeScript

vuln-node.js-express.js-app, vulnerable-graphql-api, Pixi, damn-vulnerable-nestjs, vulnerable-nextjs-app, node.nV;
maintained: fastify, hackathon-starter, node-express-boilerplate.

| Tool | Recall, listed beforehand | Recall, with later additions | Precision | False positives | Debatable | F1 |
|---|---|---|---|---|---|---|
| Sentinel | 18% (78/422) | 22% (98/445) | 78% (149/190) | 41 | 45 | 34 |
| Semgrep OSS `p/default` | 8% (32/422) | 9% (40/445) | 48% (49/103) | 54 | 54 | 15 |
| CodeQL code-scanning | 9% (40/422) | 12% (53/445) | 70% (71/102) | 31 | 96 | 20 |
| CodeQL security-extended | 11% (47/422) | 14% (63/445) | 73% (119/164) | 45 | 114 | 24 |
| njsscan | 1% (6/422) | 2% (7/445) | 67% (8/12) | 4 | 2 | 3 |

### Python

Damn-Vulnerable-GraphQL-Application, Damn-Vulnerable-RESTaurant-API-Game, DjangoGoat (its `broken` branch), vfapi,
InsecureGram, Vulnerable-API; maintained: bottle, bakerydemo.

| Tool | Recall, listed beforehand | Recall, with later additions | Precision | False positives | Debatable | F1 |
|---|---|---|---|---|---|---|
| Sentinel | 24% (28/116) | 27% (33/121) | 87% (39/45) | 6 | 8 | 41 |
| Semgrep OSS `p/default` | 16% (18/116) | 17% (21/121) | 67% (22/33) | 11 | 31 | 28 |
| CodeQL code-scanning | 9% (11/116) | 12% (14/121) | 94% (17/18) | 1 | 0 | 21 |
| CodeQL security-extended | 12% (14/116) | 15% (18/121) | 95% (21/22) | 1 | 0 | 26 |
| Bandit | 18% (21/116) | 17% (21/121) | 37% (28/75) | 47 | 6 | 24 |

### Both languages

| Tool | Recall, listed beforehand | Recall, with later additions | Precision | False positives | Debatable | F1 |
|---|---|---|---|---|---|---|
| Sentinel | 20% (106/538) | 23% (131/566) | 80% (188/235) | 47 | 53 | 36 |
| Semgrep OSS `p/default` | 9% (50/538) | 11% (61/566) | 52% (71/136) | 65 | 85 | 18 |
| CodeQL code-scanning | 9% (51/538) | 12% (67/566) | 73% (88/120) | 32 | 96 | 20 |
| CodeQL security-extended | 11% (61/538) | 14% (81/566) | 75% (140/186) | 46 | 114 | 24 |

damn-vulnerable-nestjs holds 177 of the 566 entries and every tool does badly on it. Without it, recall with additions
is: Sentinel 30% (118/389), CodeQL extended 17% (66/389), CodeQL 14% (55/389), Semgrep 14% (54/389).

### False positives on the maintained projects

| Sentinel | Semgrep | CodeQL | CodeQL ext. | Bandit | njsscan |
|---|---|---|---|---|---|
| 21 | 49 | 21 | 30 | 14 | 2 |

### Entries found per project

| Project | Entries | Sentinel | Semgrep | CodeQL | CodeQL ext. | Bandit | njsscan |
|---|---|---|---|---|---|---|---|
| vuln-node.js-express.js-app | 70 | 32 | 16 | 5 | 5 | - | 2 |
| vulnerable-graphql-api | 22 | 1 | 1 | 5 | 6 | - | 0 |
| Pixi | 80 | 21 | 1 | 13 | 19 | - | 0 |
| damn-vulnerable-nestjs | 177 | 13 | 7 | 12 | 15 | - | 0 |
| vulnerable-nextjs-app | 43 | 7 | 2 | 6 | 6 | - | 0 |
| node.nV | 53 | 24 | 13 | 12 | 12 | - | 5 |
| Damn-Vulnerable-GraphQL-Application | 40 | 3 | 4 | 0 | 2 | 3 | - |
| Damn-Vulnerable-RESTaurant-API-Game | 28 | 5 | 3 | 3 | 3 | 5 | - |
| DjangoGoat | 13 | 7 | 3 | 1 | 1 | 2 | - |
| vfapi | 9 | 2 | 1 | 1 | 1 | 5 | - |
| InsecureGram | 20 | 13 | 5 | 9 | 9 | 3 | - |
| Vulnerable-API | 11 | 3 | 5 | 0 | 2 | 3 | - |

### Where Sentinel is behind or weak (entries found)

| Class | Entries | Sentinel | Best other |
|---|---|---|---|
| Missing authorization | 98 | 13 | 0 (no other tool reports it) |
| Information exposure | 100 | 21 | CodeQL 4 |
| Logging | 45 | 9 | CodeQL ext. 18 |
| SQL injection | 59 | 6 | Bandit 8 |
| Path traversal | 14 | 2 | Semgrep 8 |
| SSRF | 9 | 1 | CodeQL 4 |
| Command injection | 8 | 3 | CodeQL ext. 6 |
| Cookie flags | 8 | 2 | CodeQL 5 |
| Cleartext storage | 15 | 1 | none |
| CSRF | 14 | 1 | Semgrep 3 |
| Business logic, ReDoS, DoS, session | 20 | 0 | 0 to 2 |

Sentinel's most frequent false positives: error objects passed to fastify's own error handling (12), CSRF on an API
authenticated by a token rather than a cookie (Pixi, 8 for one rule), NoSQL injection on values that cannot be objects
(7), SQL injection on constant strings (3).

## Set 1: contaminated by rule development

nodejs-goof, vulnerable-node, dvws-node, koa; vulpy, VAmPI, DSVW, flask.

### First measurement, before the new rules (clean at the time)

| Tool | Recall, listed beforehand | Recall, with later additions | Precision | F1 | Python recall |
|---|---|---|---|---|---|
| Sentinel | 28% | 29% | 79% | 42 | 7% |
| Semgrep OSS | 24% | 23% | 75% | 35 | 32% |
| CodeQL code-scanning | 30% | 35% | 84% | 49 | 27% |
| CodeQL security-extended | 31% | 37% | 84% | 51 | 27% |

### Current rules on set 1 (not a measure of accuracy on new code)

| Tool | Recall, listed beforehand | Recall, with later additions | Precision | False positives | Debatable | F1 |
|---|---|---|---|---|---|---|
| Sentinel | 46% (97/210) | 52% (121/232) | 91% (162/179) | 17 | 22 | 66 |
| Semgrep OSS `p/default` | 24% (50/210) | 22% (52/232) | 75% (62/83) | 21 | 51 | 34 |
| CodeQL code-scanning | 30% (63/210) | 34% (78/232) | 84% (91/108) | 17 | 81 | 48 |
| CodeQL security-extended | 31% (65/210) | 36% (83/232) | 84% (98/117) | 19 | 88 | 50 |

By language, recall with additions and precision: Sentinel 53% / 92% (JavaScript) and 50% / 84% (Python), up from 7%
Python recall. The 29 findings the new rules added were labelled: most are call sites of already listed JWT options,
raw error responses, seeded passwords and cookies without flags; two are false (clearing a cookie).

## Method

- **Projects and commits:** `targets.txt` in `evaluation/benchmark/` (set 1) and `evaluation/benchmark/set2/`. Fetched
  at pinned commits and only read, never installed or run.
- **Ground truth:** `ground-truth.json` beside each target list (file, line range, class), written from reading the
  source and the projects' own vulnerability notes, and committed before any tool was run on that set.
- **Tools:** Sentinel `review` offline; Semgrep 1.190.0 `p/default`; CodeQL 2.27.7 `code-scanning` and
  `security-extended`; Bandit 1.9.4; njsscan 1.0.2. All defaults otherwise.
- **Matching rule, the same for all tools:** same project and file, line within 2 of the entry's range, and a CWE of
  the finding belongs to the entry's class. Several findings on one entry count once. Sentinel's reports omit the CWE,
  so `sentinel-dump.ts` runs the same pipeline as `review` and keeps it.
- **Left out for every tool:** tests, docs, exploit and payload folders, lock files, dependency advisories.
- **Triage:** every unmatched finding of every tool was labelled in `triage.json` with a reason: a real issue the
  ground truth missed (set 2: 28 new entries, 24 entries given more locations), false (FP), or debatable. A decision is
  tied to the location and class, so it applies to each tool that reports it. Always debatable: missing rate limiting,
  request timeouts, security headers, container hardening, CSRF on login, registration or in seed files, and (set 2)
  findings inside vendored third-party libraries or about CDN scripts without integrity. Seeded account passwords count
  as real.
- **Run:** the `Held-out benchmark` job in `.github/workflows/clean-release-validation.yml` (manual dispatch).
  `node evaluation/benchmark/score.mjs <reports>` reproduces the tables (`BENCH_SET=set2` for set 2).

### Changes to the matching rule after seeing output (set 1)

Some correct detections carried a CWE that the pre-registered rule did not accept. These corrections were then made:
CWE overrides for `node-postgres-sqli` (SQL injection), Semgrep's hard-coded `SECRET_KEY` rule, CodeQL
`js/clear-text-cookie`, Bandit `B102`/`B307` (code execution) and `B313`-`B320` (XML); the `deser` class accepts CWE
94/95; `exposure` accepts 213 and 598; ten entries gained an extra line or CWE (`aliases` in `triage.json`).

With the original rule and no triage, recall over both languages was: Sentinel 27% (57/210), Semgrep 20% (42/210),
CodeQL 29% (61/210), CodeQL extended 30% (63/210); Bandit on Python 33% (18/55). Semgrep gains most from the
corrections. The order of the tools does not change.

Those corrections were kept unchanged for set 2. The only scorer changes made after seeing set-2 output: an extra
location added at triage no longer drops the classes a multi-class entry already had.

## Limits

- One AI assistant wrote both ground truths and did all triage; no second person reviewed them. It also read the titles
  of the commits that added the new rules (not the rule code) before writing the set-2 ground truth.
- Set-2 triage was done on rows with the tool and rule names removed, but the class of a finding can hint at its
  source. The set-1 labelling of the 29 new findings was not blind: all came from Sentinel.
- Seeded passwords and hard-coded secrets are a class Sentinel reports far more than the others (27 of 42 in set 2),
  so counting them helps it.
- The ground truth is certainly incomplete, and its granularity decides the denominators. Absolute recall figures are
  more sensitive to this than the comparison between tools.
- Mostly deliberately vulnerable code. It says little about precision on large production code.
- CodeQL's high debatable count is mainly missing rate limiting. Counting debatable findings as false would lower its
  precision far more than Sentinel's.
- CodeQL is free for public open-source code, not for every private repository.
- Any rule written from the set-2 misses contaminates set 2 too. Measure the next change on new projects.
