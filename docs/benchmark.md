# Held-out benchmark: Sentinel against free scanners

Sentinel was never tuned on the projects below (none appear in `docs/real-project-accuracy.md` or the evaluation
datasets). No Sentinel rule was changed for this measurement.

**Summary.** On JavaScript/TypeScript, Sentinel is close to CodeQL's default suite, behind CodeQL `security-extended`,
and ahead of Semgrep OSS and njsscan. On Python it is far behind every other tool: 7% recall. Over both languages
CodeQL is ahead of Sentinel, and Sentinel is ahead of Semgrep OSS. No tool found more than 42% of the listed issues
in either language. Commercial and LLM-based reviewers were not measured.

## Scoreboard

Recall is the share of ground-truth entries with at least one matching finding. Precision is true findings divided by
true plus false findings; debatable findings are left out of it.

### JavaScript / TypeScript (nodejs-goof, vulnerable-node, dvws-node, koa)

| Tool | Recall, listed beforehand | Recall, with later additions | Precision | False positives | Debatable | F1 |
|---|---|---|---|---|---|---|
| Sentinel | 35% (54/155) | 36% (61/170) | 80% (73/91) | 18 | 11 | 50 |
| Semgrep OSS `p/default` | 22% (34/155) | 20% (34/170) | 71% (34/48) | 14 | 18 | 31 |
| CodeQL code-scanning | 33% (51/155) | 37% (63/170) | 87% (72/83) | 11 | 78 | 52 |
| CodeQL security-extended | 34% (53/155) | 40% (68/170) | 86% (79/92) | 13 | 85 | 55 |
| njsscan | 3% (4/155) | 2% (4/170) | 67% (4/6) | 2 | 0 | 5 |

### Python (vulpy, VAmPI, DSVW, flask)

| Tool | Recall, listed beforehand | Recall, with later additions | Precision | False positives | Debatable | F1 |
|---|---|---|---|---|---|---|
| Sentinel | 7% (4/55) | 7% (4/56) | 67% (6/9) | 3 | 1 | 13 |
| Semgrep OSS `p/default` | 29% (16/55) | 32% (18/56) | 80% (28/35) | 7 | 33 | 46 |
| CodeQL code-scanning | 22% (12/55) | 27% (15/56) | 76% (19/25) | 6 | 3 | 40 |
| CodeQL security-extended | 22% (12/55) | 27% (15/56) | 76% (19/25) | 6 | 3 | 40 |
| Bandit | 35% (19/55) | 36% (20/56) | 50% (24/48) | 24 | 33 | 42 |

### Both languages

| Tool | Recall, listed beforehand | Recall, with later additions | Precision | False positives | Debatable | F1 |
|---|---|---|---|---|---|---|
| Sentinel | 28% (58/210) | 29% (65/226) | 79% (79/100) | 21 | 12 | 42 |
| Semgrep OSS `p/default` | 24% (50/210) | 23% (52/226) | 75% (62/83) | 21 | 51 | 35 |
| CodeQL code-scanning | 30% (63/210) | 35% (78/226) | 84% (91/108) | 17 | 81 | 49 |
| CodeQL security-extended | 31% (65/210) | 37% (83/226) | 84% (98/117) | 19 | 88 | 51 |

### Only entries located in `.js`, `.ts` or `.py` files

Templates, Svelte components and configuration files are left out, so file types a tool does not read do not count.

| Tool | JavaScript / TypeScript | Python |
|---|---|---|
| Sentinel | 37% (59/158) | 7% (4/54) |
| Semgrep OSS | 20% (31/158) | 33% (18/54) |
| CodeQL code-scanning | 39% (62/158) | 28% (15/54) |
| CodeQL security-extended | 42% (67/158) | 28% (15/54) |
| Bandit | n/a | 37% (20/54) |
| njsscan | 1% (1/158) | n/a |

### False positives on fixed or maintained code (koa, flask, vulpy `good/`, clean seed files)

| Sentinel | Semgrep | CodeQL (both suites) | Bandit | njsscan |
|---|---|---|---|---|
| 4 | 5 | 2 | 13 | 0 |

### Entries found per project

| Project | Entries | Sentinel | Semgrep | CodeQL | CodeQL ext. | Bandit | njsscan |
|---|---|---|---|---|---|---|---|
| nodejs-goof | 28 | 6 | 4 | 10 | 13 | - | 2 |
| vulnerable-node | 55 | 28 | 18 | 27 | 29 | - | 2 |
| dvws-node | 87 | 27 | 12 | 26 | 26 | - | 0 |
| vulpy | 21 | 2 | 10 | 6 | 6 | 10 | - |
| VAmPI | 10 | 2 | 1 | 1 | 1 | 2 | - |
| DSVW | 25 | 0 | 7 | 8 | 8 | 8 | - |

Sentinel reported nothing on DSVW, a deliberately vulnerable Python server, and marked the review `PASS`. Its review
of flask was `INCOMPLETE` (the Python taint and template analyzers ran partially).

## Method

- **Projects and commits:** `evaluation/benchmark/targets.txt`. Six deliberately vulnerable applications and two
  maintained libraries (koa, flask). They were fetched at pinned commits and only read, never installed or run.
- **Ground truth:** `evaluation/benchmark/ground-truth.json` (file, line range, class), written from reading the source
  and the projects' own vulnerability notes, and committed before any tool was run on these projects.
- **Tools:** Sentinel `review` offline; Semgrep 1.190.0 `p/default`; CodeQL 2.27.7 `code-scanning` and
  `security-extended`; Bandit 1.9.4; njsscan 1.0.2. All defaults otherwise.
- **Matching rule, the same for all tools:** same project and file, line within 2 of the entry's range, and a CWE of
  the finding belongs to the entry's class. Several findings on one entry count once. Sentinel's reports omit the CWE,
  so `sentinel-dump.ts` runs the same pipeline as `review` and keeps it.
- **Left out for every tool:** tests, docs, exploit and payload folders, lock files, dependency advisories.
- **Triage:** every unmatched finding was labelled in `evaluation/benchmark/triage.json` with a reason: a real issue
  the ground truth missed (16 added), false (FP), or debatable. A decision is tied to the location and class, so it
  applies to each tool that reports it. Always debatable: missing rate limiting, request timeouts, security headers,
  container hardening, CSRF on login or in seed files.
- **Run:** the `Held-out benchmark` job in `.github/workflows/clean-release-validation.yml` (manual dispatch).
  `node evaluation/benchmark/score.mjs <reports>` reproduces the tables.

### Changes to the matching rule after seeing output

Some correct detections carried a CWE that the pre-registered rule did not accept. These corrections were then made:
CWE overrides for `node-postgres-sqli` (SQL injection), Semgrep's hard-coded `SECRET_KEY` rule, CodeQL
`js/clear-text-cookie`, Bandit `B102`/`B307` (code execution) and `B313`-`B320` (XML); the `deser` class accepts CWE
94/95; `exposure` accepts 213 and 598; ten entries gained an extra line or CWE (`aliases` in `triage.json`).

With the original rule and no triage, recall over both languages was: Sentinel 27% (57/210), Semgrep 20% (42/210),
CodeQL 29% (61/210), CodeQL extended 30% (63/210); Bandit on Python 33% (18/55). Semgrep gains most from the
corrections. The order of the tools does not change.

## Limits

- Small sample: six vulnerable applications. Differences of a few points mean nothing.
- Mostly deliberately vulnerable code. It says little about precision on large production code.
- One AI assistant wrote the ground truth and did the triage. Triage was not blind to which tool reported a finding,
  and no second person reviewed either file.
- The ground truth is certainly incomplete, and its granularity decides the denominators (dvws-node counts each of
  seven JWT verification sites).
- CodeQL's high debatable count is mainly missing rate limiting. Counting debatable findings as false would lower its
  precision far more than Sentinel's.
- CodeQL is free for public open-source code, not for every private repository.
- Rules written from the misses below will be tuned on these projects. Measure the next change on new ones.

## Sentinel's misses by class

Counts are entries Sentinel missed out of entries in that class (with later additions). The examples are synthetic.

| Class | Missed | Synthetic example of the pattern |
|---|---|---|
| Missing authorization or ownership check | 16/21 | `app.get('/reports/:id', auth, async (req, res) => res.json(await Report.findById(req.params.id)))`; a route with no `auth` at all; GraphQL resolvers |
| Information exposure | 13/14 | `res.send(err)`; returning a whole user document with `passwordHash`; `res.json(process.env)` |
| XSS | 14/15 | `.ejs` `<%- note %>`; Svelte `{@html body}`; Jinja `{{ text\|safe }}`; `self.wfile.write("<p>%s</p>" % name)`; inline script writing `location.hash` to `innerHTML` |
| Hard-coded secrets | 11/18 | `{ name: 'ops', password: 'changeme1' }` in seed data; `password: "..."` in a DB config or compose file; `key = 'base64...'` passed to `Fernet(key)`; `app.config['SECRET_KEY'] = 'abc'` |
| SQL injection | 10/15 | Python `cur.execute("... WHERE name='%s'" % name)` / `.format()` / f-string; `params["id"]` from a hand-parsed query string; `UPDATE` with column names from `Object.keys(req.body)` |
| Mass assignment | 9/10 | `new User(req.body)`; `Object.assign(account, req.body)`; `role: req.body.role \|\| 'user'` |
| Logging | 8/8 | `console.log('login', password)`; `logger.info('user ' + req.body.name)` |
| JWT verification | 7/8 | `jwt.verify(t, key, { algorithms: ['HS256', 'none'], ignoreExpiration: true })` with the options held in a variable |
| Path traversal | 7/11 | Python `open(params["path"])`; upload `name` in `path.join(dir, name)`; zip entry names; JWT `kid` as a file name |
| Random / weak crypto | 7/9 | Python `random.random()` for session ids; `createCipheriv('des-ecb', ...)`; UUIDv1 as an access token |
| CSRF | 5/7 | Python forms or GET handlers that change state; WebSocket upgrade with no `Origin` check |
| ReDoS | 5/5 | `new RegExp(req.query.q)`; `/^(\w+\.?)+@/` on request input; `re.search` with nested quantifiers |
| XXE | 3/3 | `libxmljs.parseXml(body, { noent: true })`; `lxml.etree.XMLParser(resolve_entities=True)` |
| Code, command, template | 6/12 | Python `exec(fetched_text)`, `params["fmt"].format(obj=obj)`; `exec('convert ' + url)` behind a regex match; `res.render('page', req.body)` |
| SSRF | 4/6 | Python `urlopen(params["url"])`; key set URL read from a token header |
| Cleartext storage | 4/6 | card number or password written to the database unhashed |
| Cookies, session | 4/5 | `session({ cookie: {} })` without `httpOnly`/`secure`; login without `req.session.regenerate` |
| XPath, LDAP, XML, header injection | 7/7 | `tree.xpath("//u[name='%s']" % n)`; `'(uid=' + name + ')'`; XML built by concatenation; user value in `send_header` |
| Prototype pollution, NoSQL, redirect | small | recursive merge of `req.body`; `find(req.body.filter)`; `res.writeHead(302, { Location: req.query.to })` |
| postMessage, business logic, timing, DoS | 6/6 | `window.parent.postMessage(token, '*')`; no `event.origin` check; negative `quantity`; `"x" * int(params["size"])` |

The Python gap is the largest item: classic `%`/`.format()` SQL, `http.server` request handling, Jinja `|safe`,
hard-coded Flask keys, `random` and `exec` are found by Semgrep or Bandit and not by Sentinel.

### Sentinel's false positives

Mostly: CSRF on routes authenticated by a bearer header (5); "excessive data exposure" for any `SELECT *` (5);
ownership (IDOR/BOLA) findings on public or already-checked resources (4); NoSQL injection on route parameters, which
are always strings (3).
