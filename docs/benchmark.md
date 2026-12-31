# Held-out benchmark: Sentinel against free scanners

Nine sets of projects, scored with one rule. **Set 9 is the only untuned figure.** Sets 1 to 8 have been used to change
Sentinel's rules, so their numbers no longer say what it does on new code.

**Summary (set 9).** Over both languages Sentinel found 55% of the listed issues, against 24% for CodeQL
`security-extended`, 22% for CodeQL's default suite and 19% for Semgrep, and still missed 45%. One in four of its findings
that could be judged was wrong (75% precision, against 50% for CodeQL, 45% for Semgrep and 37% for CodeQL extended). On the
thirteen maintained projects it raised 49 false alarms (Semgrep 69, CodeQL 53, CodeQL extended 99). Strict mode cut that to
16 and raised precision to 81%, but recall fell to 29%. An AI wrote the answer key and AIs judged the findings; no person
has checked either. Commercial and LLM-based reviewers were not measured.

First measurement of each recent set, before its projects were used to change a rule:

| Set | Sentinel recall | Sentinel precision | Strict recall | Strict precision | CodeQL recall | CodeQL precision |
|---|---|---|---|---|---|---|
| 5 | 52% | 76% | 32% | 86% | 30% | 78% |
| 6 | 41% | 68% | 21% | 80% | 19% | 58% |
| 8 | 55% | 81% | 30% | 85% | 29% | 82% |
| 9 | 55% | 75% | 29% | 81% | 22% | 50% |

The projects differ from set to set, so small differences between rows mean little. Recall includes issues added at triage.

## Set 9: untuned

18 deliberately vulnerable and 13 maintained applications, none used in earlier sets, plus one collection reported apart.
The ground truth was locked by its hash (`set9/LOCK.md`, `ae5b6e2`) before any tool ran; the rules measured are those of
`a26c922`. [Workflow run](https://github.com/spideyyy-man/Sentinel/actions/runs/52794949973) (its scoreboards predate
triage). The answer key and `triage.json` are not in the repository yet, because they describe unfixed flaws in other
people's projects; until they are, nobody else can reproduce these tables.

### Both languages

| Tool | Recall, listed beforehand | Recall, with later additions | Precision | False positives | Debatable | F1 |
|---|---|---|---|---|---|---|
| Sentinel | 55% (143/260) | 55% (150/271) | 75% (202/271) | 69 | 114 | 64 |
| Sentinel, strict mode | 30% (78/260) | 29% (79/271) | 81% (87/108) | 21 | 31 | 43 |
| Semgrep OSS `p/default` | 15% (40/260) | 19% (52/271) | 45% (77/172) | 95 | 50 | 27 |
| CodeQL code-scanning | 22% (56/260) | 22% (60/271) | 50% (62/125) | 63 | 65 | 31 |
| CodeQL security-extended | 23% (60/260) | 24% (64/271) | 37% (70/189) | 119 | 95 | 29 |

`websploit/The-Art-of-Hacking`, a collection of small training apps, holds 79 of the 339 listed entries. It was left out of
the headline before scoring (`BENCH_EXCLUDE`). With it: Sentinel recall 60% (210/350), precision 77%; Semgrep 27% and 54%;
CodeQL 31% and 64%; CodeQL extended 32% and 52%.

### JavaScript / TypeScript (11 vulnerable apps, 6 maintained)

| Tool | Recall, listed beforehand | Recall, with later additions | Precision | False positives | Debatable | F1 |
|---|---|---|---|---|---|---|
| Sentinel | 53% (93/175) | 55% (98/179) | 75% (135/180) | 45 | 84 | 63 |
| Sentinel, strict mode | 29% (51/175) | 29% (52/179) | 78% (60/77) | 17 | 19 | 42 |
| Semgrep OSS `p/default` | 10% (17/175) | 11% (20/179) | 32% (28/87) | 59 | 27 | 17 |
| CodeQL code-scanning | 19% (33/175) | 20% (36/179) | 42% (38/91) | 53 | 54 | 27 |
| CodeQL security-extended | 21% (36/175) | 22% (39/179) | 31% (44/142) | 98 | 78 | 26 |
| njsscan | 1% (1/175) | 1% (2/179) | 27% (4/15) | 11 | 0 | 2 |

### Python (7 vulnerable apps, 7 maintained)

| Tool | Recall, listed beforehand | Recall, with later additions | Precision | False positives | Debatable | F1 |
|---|---|---|---|---|---|---|
| Sentinel | 59% (50/85) | 57% (52/92) | 74% (67/91) | 24 | 30 | 64 |
| Sentinel, strict mode | 32% (27/85) | 29% (27/92) | 87% (27/31) | 4 | 12 | 44 |
| Semgrep OSS `p/default` | 27% (23/85) | 35% (32/92) | 58% (49/85) | 36 | 23 | 43 |
| CodeQL code-scanning | 27% (23/85) | 26% (24/92) | 71% (24/34) | 10 | 11 | 38 |
| CodeQL security-extended | 28% (24/85) | 27% (25/92) | 55% (26/47) | 21 | 17 | 36 |
| Bandit | 25% (21/85) | 23% (21/92) | 16% (23/141) | 118 | 19 | 19 |

### What Sentinel missed, and how the findings were judged

- Weakest classes (found of listed): authentication 1 of 13, denial of service 0 of 7, CSRF 3 of 12, prototype pollution
  1 of 4, weak randomness 2 of 7, access control 16 of 38. No tool found 97 of the 121 issues Sentinel missed.
- On maintained code it does much worse than the headline: 9 of the 38 issues listed there were found.
- One local desktop tool caused 18 of the 69 false positives, nearly all path traversal warnings about paths its own user picks.
- 759 unmatched locations were judged by four AI assistants, with the tool hidden: 107 real, 193 debatable, 459 false. The
  class of a finding can still hint at its tool, and three judges had seen the answer key before writing down every verdict.
- A fifth judged 80 of them again without seeing the first verdicts and agreed on 74 (93%).

## Set 6: since used to change the rules

The figures below are the first measurement, taken when set 6 was still unseen.

17 deliberately vulnerable applications and 18 maintained applications, none used in sets 1 to 5 or
`docs/real-project-accuracy.md`. The ground truth (322 entries, no project above 11% of them) was committed (`845f89e`)
before any tool was run on them; the rules measured are those of `297affb`.
[Workflow run](https://github.com/spideyyy-man/Sentinel/actions/runs/51697353799) (job `Held-out benchmark (set6)`; its
scoreboards predate triage, so they show unlabelled findings). "Strict mode" counts only the findings Sentinel gives high confidence, as `--strict` does.

### Did tuning on sets 1 to 5 carry over?

The rules from before the last round of changes (`06c50d9`) were run on set 6 as well
([run](https://github.com/spideyyy-man/Sentinel/actions/runs/51701685281)). The round was tuned with sets 1 to 5 in view.

| Rules | Set 5 recall | Set 5 precision | Set 6 recall | Set 6 precision | Set 6 strict recall | Set 6 strict precision |
|---|---|---|---|---|---|---|
| Before the round | 52% (211/403) | 76% (303/399) | 37% (121/328) | 66% (259/394) | 21% (68/328) | 80% (121/151) |
| After the round | 85% (345/408) | 98% (496/506) | 41% (134/328) | 68% (297/437) | 21% (68/328) | 80% (121/152) |
| After the false-alarm round (`691b83b`) | 84% (343/408) | 98% (471/481) | 40% (131/328) | 70% (252/358) | 21% (68/328) | 86% (120/140) |

Most of the gain on set 5 did not carry over to new code. 17 findings of the older rules on set 6 (6 in strict mode) were
not judged and are left out of its precision.

The false-alarm round used 70 other maintained apps, not set 6 ([run](https://github.com/spideyyy-man/Sentinel/actions/runs/51770327587)):
false positives on set 6 fell from 140 to 106, in strict mode from 31 to 20. On 50 maintained apps nobody had looked at,
most findings are still false alarms: see `evaluation/corpus/README.md`. Set 6 is half vulnerable apps, so its precision is
higher than what a well-kept project will see.

### JavaScript / TypeScript

KoaTestBench, nestjs-graphql-ctf, istbank-banking-app-main, vibe-audit-lab-mini, fintech-vuln-app, vulnerable-rest-api,
nodejs-vulnerable-app, VulnerableMCP, fastify-vulnerable-ex1; maintained: DumbDrop, ByteStash, PairDrop, pingvin-share,
cusdis, pupflare, couplecards, outlook-mail-manager, chegou.

| Tool | Recall, listed beforehand | Recall, with later additions | Precision | False positives | Debatable | F1 |
|---|---|---|---|---|---|---|
| Sentinel | 43% (71/166) | 45% (75/168) | 58% (153/262) | 109 | 58 | 51 |
| Sentinel, strict mode | 16% (27/166) | 16% (27/168) | 65% (31/48) | 17 | 30 | 26 |
| Semgrep OSS `p/default` | 7% (12/166) | 8% (14/168) | 27% (18/66) | 48 | 32 | 13 |
| CodeQL code-scanning | 14% (24/166) | 16% (27/168) | 40% (34/84) | 50 | 48 | 23 |
| CodeQL security-extended | 16% (26/166) | 18% (31/168) | 44% (51/115) | 64 | 65 | 26 |
| njsscan | 0% (0/166) | 0% (0/168) | 0% (0/2) | 2 | 0 | 0 |

### Python

Tornado_Demo_Vuln_App, damn-vulnerable-MCP-server, Django_CyberSchool, llm-vulnerable-recruitment-app, InsecureCodeLab,
logic-lab-security, vulnerable-web-app (qeeqbox), hackthis; maintained: metube, webssh, dpaste, bepasty-server, snappass,
flatnotes, pinry, LibreTranslate, timetagger.

| Tool | Recall, listed beforehand | Recall, with later additions | Precision | False positives | Debatable | F1 |
|---|---|---|---|---|---|---|
| Sentinel | 37% (57/156) | 37% (59/160) | 82% (144/175) | 31 | 34 | 51 |
| Sentinel, strict mode | 26% (41/156) | 26% (41/160) | 87% (90/104) | 14 | 28 | 40 |
| Semgrep OSS `p/default` | 20% (31/156) | 24% (38/160) | 46% (80/174) | 94 | 54 | 31 |
| CodeQL code-scanning | 20% (31/156) | 21% (34/160) | 72% (77/107) | 30 | 3 | 33 |
| CodeQL security-extended | 22% (34/156) | 24% (39/160) | 72% (101/140) | 39 | 4 | 36 |
| Bandit | 20% (31/156) | 20% (32/160) | 35% (83/235) | 152 | 61 | 26 |

### Both languages

| Tool | Recall, listed beforehand | Recall, with later additions | Precision | False positives | Debatable | F1 |
|---|---|---|---|---|---|---|
| Sentinel | 40% (128/322) | 41% (134/328) | 68% (297/437) | 140 | 92 | 51 |
| Sentinel, strict mode | 21% (68/322) | 21% (68/328) | 80% (121/152) | 31 | 58 | 33 |
| Semgrep OSS `p/default` | 13% (43/322) | 16% (52/328) | 41% (98/240) | 142 | 86 | 23 |
| CodeQL code-scanning | 17% (55/322) | 19% (61/328) | 58% (111/191) | 80 | 51 | 28 |
| CodeQL security-extended | 19% (60/322) | 21% (70/328) | 60% (152/255) | 103 | 69 | 31 |

Hard-coded secrets are a class Sentinel reports far more than the others. Without the 24 `secret` entries, recall with
later additions is: Sentinel 38% (117/304), CodeQL extended 23% (70/304), CodeQL 20% (61/304), Sentinel strict 19%
(59/304), Semgrep 16% (49/304). No tool found 166 of the 328 entries; 60 were found by Sentinel only, and 28 by another
tool but not by Sentinel.

### False positives on the maintained projects

| Sentinel | Sentinel, strict | Semgrep | CodeQL | CodeQL ext. | Bandit | njsscan |
|---|---|---|---|---|---|---|
| 126 | 23 | 92 | 70 | 92 | 127 | 0 |

In normal mode Sentinel raised more false alarms here than Semgrep or CodeQL. They are spread over DumbDrop (24),
couplecards (23), pingvin-share (19), ByteStash (17), outlook-mail-manager (14) and others. A further 64 Sentinel
findings on these projects are debatable (43 in strict mode) and 62 are real (4 in strict mode).

Sentinel's false positives by rule, all 35 projects:

| Rule | Normal | Strict | What went wrong |
|---|---|---|---|
| FE-DOM-XSS | 24 | 1 | output of an escaping template tag (20 in couplecards), generated QR codes |
| BE-BOLA-IDOR, TAINT-IDOR | 33 | 0 | access checked in a guard, public resources, an application with one user |
| TAINT-LOG-INJECTION, TAINT-SENSITIVE-LOG | 17 | 0 | names already cleaned and ids made by the server (all DumbDrop) |
| PY-HARDCODED-SECRET | 8 | 8 | values in a test file named `tests.py` (snappass) |
| BE-CSRF-MISSING, PY-CSRF | 8 | 0 | SameSite cookie, or an origin check |
| TAINT-PATH-TRAVERSAL, PY-PATH-TRAVERSAL | 7 | 6 | path checked, or built from a checked id |
| FE-RAW-HTML-TEMPLATE | 6 | 0 | value escaped before use |
| SEC-HARDCODED-CREDENTIAL, SEC-DB-CONN | 7 | 2 | sample values in comments, names that are not credentials |
| PY-IDOR-BOLA | 4 | 4 | owner or membership checked in the query or just before |
| BE-MASS-ASSIGNMENT | 3 | 0 | model keeps a list of allowed fields |
| BE-JWT-DECODE-UNVERIFIED | 2 | 2 | token signed one line earlier, function never used |
| TAINT-OPEN-REDIRECT | 2 | 2 | target checked to be on the same site |
| FS-CLIENT-TRUSTED-SENSITIVE-FIELDS | 2 | 0 | route for administrators |
| CFG-COMMITTED-ENV, CFG-CTX-SECRET, PY-SQL-INJECTION, BE-UNRESTRICTED-UPLOAD, BE-INSECURE-COOKIE, BE-SCRIPT-JSON-INJECTION | 1 each | 1 each | value `disabled`, a folder path, allowed column names, demo mode, cookie being deleted, site owner's own setting |
| 11 other rules | 1 each | 0 | |

### Entries found per project

| Project | Entries | Sentinel | Strict | Semgrep | CodeQL | CodeQL ext. | Bandit | njsscan |
|---|---|---|---|---|---|---|---|---|
| KoaTestBench | 3 | 0 | 0 | 0 | 0 | 0 | - | 0 |
| nestjs-graphql-ctf | 8 | 4 | 2 | 0 | 1 | 1 | - | 0 |
| istbank-banking-app-main | 13 | 1 | 1 | 0 | 0 | 0 | - | 0 |
| vibe-audit-lab-mini | 10 | 0 | 0 | 1 | 0 | 0 | - | 0 |
| fintech-vuln-app | 25 | 15 | 3 | 2 | 3 | 3 | - | 0 |
| vulnerable-rest-api | 22 | 14 | 1 | 0 | 1 | 2 | - | 0 |
| nodejs-vulnerable-app | 15 | 12 | 6 | 4 | 7 | 8 | - | 0 |
| VulnerableMCP | 22 | 13 | 10 | 5 | 8 | 9 | - | 0 |
| fastify-vulnerable-ex1 | 2 | 0 | 0 | 0 | 0 | 0 | - | 0 |
| Tornado_Demo_Vuln_App | 4 | 3 | 1 | 1 | 1 | 1 | 1 | - |
| damn-vulnerable-MCP-server | 30 | 5 | 5 | 6 | 0 | 1 | 8 | - |
| Django_CyberSchool | 16 | 7 | 7 | 8 | 3 | 3 | 6 | - |
| llm-vulnerable-recruitment-app | 7 | 3 | 2 | 1 | 1 | 1 | 2 | - |
| InsecureCodeLab | 21 | 16 | 11 | 12 | 14 | 14 | 3 | - |
| logic-lab-security | 25 | 2 | 1 | 0 | 0 | 0 | 0 | - |
| vulnerable-web-app | 34 | 16 | 12 | 9 | 12 | 13 | 10 | - |
| hackthis | 4 | 4 | 2 | 0 | 1 | 1 | 1 | - |
| DumbDrop | 6 | 2 | 0 | 0 | 3 | 3 | - | 0 |
| ByteStash | 3 | 2 | 0 | 0 | 0 | 0 | - | 0 |
| PairDrop | 4 | 1 | 0 | 0 | 0 | 0 | - | 0 |
| pingvin-share | 16 | 4 | 2 | 0 | 2 | 2 | - | 0 |
| cusdis | 8 | 2 | 0 | 0 | 0 | 0 | - | 0 |
| pupflare | 2 | 1 | 0 | 0 | 1 | 1 | - | 0 |
| couplecards | 0 | 0 | 0 | 0 | 0 | 0 | - | 0 |
| outlook-mail-manager | 9 | 4 | 2 | 2 | 1 | 2 | - | 0 |
| chegou | 0 | 0 | 0 | 0 | 0 | 0 | - | 0 |
| metube | 2 | 1 | 0 | 0 | 0 | 1 | 0 | - |
| webssh | 5 | 1 | 0 | 0 | 1 | 2 | 0 | - |
| dpaste | 2 | 0 | 0 | 1 | 0 | 0 | 1 | - |
| bepasty-server | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - |
| snappass | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - |
| flatnotes | 3 | 1 | 0 | 0 | 1 | 2 | 0 | - |
| pinry | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - |
| LibreTranslate | 3 | 0 | 0 | 0 | 0 | 0 | 0 | - |
| timetagger | 4 | 0 | 0 | 0 | 0 | 0 | 0 | - |

### Entries found per class

| Class | Entries | Sentinel | Strict | Semgrep | CodeQL | CodeQL ext. | Bandit | njsscan |
|---|---|---|---|---|---|---|---|---|
| sqli | 26 | 25 | 12 | 7 | 12 | 12 | 8 | 0 |
| cmdi | 8 | 4 | 4 | 6 | 4 | 4 | 4 | 0 |
| codei | 6 | 2 | 2 | 5 | 1 | 1 | 5 | 0 |
| template | 9 | 7 | 7 | 9 | 6 | 6 | 0 | 0 |
| deser | 2 | 1 | 0 | 2 | 1 | 1 | 2 | 0 |
| xss | 24 | 11 | 2 | 4 | 3 | 3 | 1 | 0 |
| path | 12 | 8 | 8 | 3 | 6 | 6 | 0 | 0 |
| upload | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| ssrf | 8 | 4 | 4 | 3 | 4 | 4 | 1 | 0 |
| redirect | 4 | 1 | 1 | 0 | 2 | 2 | 0 | 0 |
| xxe | 3 | 2 | 2 | 1 | 2 | 2 | 1 | 0 |
| xpath | 1 | 1 | 1 | 0 | 1 | 1 | 0 | 0 |
| headerinj | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| proto | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| massassign | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| access | 57 | 6 | 2 | 0 | 0 | 0 | 0 | 0 |
| authn | 14 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| jwt | 3 | 1 | 0 | 0 | 1 | 1 | 0 | 0 |
| session | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| secret | 24 | 17 | 9 | 3 | 0 | 0 | 6 | 0 |
| crypto | 5 | 3 | 2 | 2 | 2 | 2 | 0 | 0 |
| random | 1 | 1 | 1 | 0 | 0 | 0 | 1 | 0 |
| csrf | 3 | 1 | 0 | 2 | 0 | 0 | 0 | 0 |
| cors | 2 | 1 | 1 | 1 | 1 | 1 | 0 | 0 |
| cookie | 9 | 3 | 3 | 1 | 1 | 1 | 0 | 0 |
| debug | 4 | 3 | 3 | 2 | 2 | 2 | 2 | 0 |
| exposure | 40 | 12 | 1 | 1 | 2 | 2 | 0 | 0 |
| logging | 23 | 12 | 0 | 0 | 7 | 15 | 0 | 0 |
| cleartext | 13 | 6 | 3 | 0 | 1 | 2 | 1 | 0 |
| redos | 1 | 0 | 0 | 0 | 1 | 1 | 0 | 0 |
| dos | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| logic | 14 | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| postmessage | 1 | 1 | 0 | 0 | 1 | 1 | 0 | 0 |

Sentinel is behind at least one other tool on command and code injection, templates, deserialization, redirects, CSRF,
logging and ReDoS. It finds none of the 14 authentication entries, 6 of the 57 missing-authorization ones and 1 of the 14
business-logic ones; the other tools find none of these. In strict mode it also falls behind on XSS, JWT, error exposure
and `postMessage`.

## Set 5: since used to change the rules

The figures below are the first measurement, taken when set 5 was still unseen.

19 deliberately vulnerable or knowingly flawed applications and 15 maintained applications, none used in sets 1 to 4 or
`docs/real-project-accuracy.md`. The ground truth (381 entries, no project above 11% of them) was committed (`63d722d`)
before any tool was run on them; the rules measured are those of `b4f0e92`.
[Workflow run](https://github.com/spideyyy-man/Sentinel/actions/runs/51671659365) (job `Held-out benchmark (set5)`; its
scoreboards predate triage, so they show unlabelled findings). "Strict mode" counts only the findings Sentinel gives high confidence, as `--strict` does.

### JavaScript / TypeScript

vuln-nodejs-app, vulnerable-web-app, nextjs-vulnerable-app, vulnparty-js, penetration-testing-challenge,
vulnerable-typescript-app, vulnshop, multi-tenant-invoicing-vulnerable, pantry-lab-node, onesie-life; maintained: kutt,
expressCart, passport/todos-express-password, nestjs-realworld-example-app, nextjs/saas-starter,
node-typescript-koa-rest, delvedor/fastify-example, node-express-mongoose-demo.

| Tool | Recall, listed beforehand | Recall, with later additions | Precision | False positives | Debatable | F1 |
|---|---|---|---|---|---|---|
| Sentinel | 49% (97/196) | 53% (113/214) | 75% (175/234) | 59 | 137 | 62 |
| Sentinel, strict mode | 27% (53/196) | 30% (64/214) | 83% (85/102) | 17 | 97 | 44 |
| Semgrep OSS `p/default` | 12% (23/196) | 19% (40/214) | 29% (47/160) | 113 | 62 | 23 |
| CodeQL code-scanning | 30% (58/196) | 30% (65/214) | 81% (82/101) | 19 | 288 | 44 |
| CodeQL security-extended | 30% (58/196) | 32% (69/214) | 72% (104/145) | 41 | 313 | 44 |
| njsscan | 2% (4/196) | 2% (4/214) | 5% (6/124) | 118 | 6 | 3 |

### Python

DSVPWA, VulnWebApp, breakableflask, hackable, lets-be-bad-guys, python-insecure-app, vulnerable-api, faultshop, DjanGoat;
maintained: microblog, linkding, shynet, isso, flask-todolist, full-stack-fastapi-template, flaskbb.

| Tool | Recall, listed beforehand | Recall, with later additions | Precision | False positives | Debatable | F1 |
|---|---|---|---|---|---|---|
| Sentinel | 49% (91/185) | 52% (98/189) | 78% (128/165) | 37 | 60 | 62 |
| Sentinel, strict mode | 35% (64/185) | 35% (66/189) | 88% (84/95) | 11 | 30 | 50 |
| Semgrep OSS `p/default` | 30% (55/185) | 34% (65/189) | 44% (132/300) | 168 | 83 | 39 |
| CodeQL code-scanning | 26% (48/185) | 29% (55/189) | 74% (64/87) | 23 | 3 | 42 |
| CodeQL security-extended | 26% (49/185) | 30% (56/189) | 71% (65/92) | 27 | 5 | 42 |
| Bandit | 25% (47/185) | 25% (47/189) | 32% (60/188) | 128 | 22 | 28 |

Bandit could not parse VulnWebApp (Python 2 syntax), so it scores 0 of 33 there.

### Both languages

| Tool | Recall, listed beforehand | Recall, with later additions | Precision | False positives | Debatable | F1 |
|---|---|---|---|---|---|---|
| Sentinel | 49% (188/381) | 52% (211/403) | 76% (303/399) | 96 | 197 | 62 |
| Sentinel, strict mode | 31% (117/381) | 32% (130/403) | 86% (169/197) | 28 | 127 | 47 |
| Semgrep OSS `p/default` | 20% (78/381) | 26% (105/403) | 39% (179/460) | 281 | 145 | 31 |
| CodeQL code-scanning | 28% (106/381) | 30% (120/403) | 78% (146/188) | 42 | 291 | 43 |
| CodeQL security-extended | 28% (107/381) | 31% (125/403) | 71% (169/237) | 68 | 318 | 43 |

Hard-coded secrets are a class Sentinel reports far more than the others. Without the 47 `secret` entries, recall with
later additions is: Sentinel 50% (178/356), CodeQL extended 35% (125/356), CodeQL 34% (120/356), Sentinel strict 30%
(108/356), Semgrep 27% (97/356).

### False positives on the maintained projects

| Sentinel | Sentinel, strict | Semgrep | CodeQL | CodeQL ext. | Bandit | njsscan |
|---|---|---|---|---|---|---|
| 64 | 20 | 207 | 28 | 53 | 92 | 56 |

expressCart alone gives 34 of Sentinel's 64 (12 of 20 in strict mode), 15 of CodeQL's 28 and 34 of CodeQL extended's 53.
Without it: Sentinel 30, strict 8, CodeQL 13, CodeQL extended 19, Semgrep 149. A further 153 Sentinel findings on these
projects are debatable (112 in strict mode; CodeQL 200, mostly missing rate limiting) and 33 are real (24 in strict mode).

Sentinel's false positives by rule:

| Rule | Normal | Strict | What went wrong |
|---|---|---|---|
| SEC-HARDCODED-CREDENTIAL | 10 | 0 | placeholders in example configuration, a test password |
| BE-DYNAMIC-CODE-EXEC | 7 | 0 | `require` of a file named by the code or the configuration |
| BE-BOLA-IDOR | 7 | 0 | staff routes behind a login middleware, public resources |
| TAINT-NOSQL-INJECTION, BE-NOSQL-INJECTION | 7 | 7 | value already validated as a string, or not from the request |
| FE-DOM-XSS | 6 | 0 | output of an escaping template renderer or a sanitizer |
| BE-CSRF-STATE-CHANGING-GET, BE-CSRF-MISSING | 6 | 6 | payment callbacks and other routes with no login to abuse |
| PY-TEMPLATE-XSS | 5 | 0 | fixed or already escaped values |
| BE-MISSING-AUTHZ | 3 | 0 | authorization done in a middleware |
| PY-SSRF | 3 | 2 | requests sent through the application's address-checking client |
| PY-CSRF | 2 | 0 | token API without cookie authentication |
| BE-CLEARTEXT-PASSWORD, PY-FILE-UPLOAD, PY-OPEN-REDIRECT, PY-INSECURE-RANDOM, PY-XSS | 1 each | 1 each | hashed later, guarded path, checked target, demo data, JSON response |
| BE-ERROR-EXPOSURE, FE-RAW-HTML-TEMPLATE, PY-PATH-TRAVERSAL | 1 each | 0 | view prints only the message, escaped value, guarded path |

### Entries found per project

| Project | Entries | Sentinel | Strict | Semgrep | CodeQL | CodeQL ext. | Bandit | njsscan |
|---|---|---|---|---|---|---|---|---|
| vuln-nodejs-app | 43 | 22 | 12 | 13 | 21 | 22 | - | 4 |
| vulnerable-web-app | 13 | 6 | 4 | 4 | 8 | 8 | - | 0 |
| nextjs-vulnerable-app | 3 | 1 | 1 | 0 | 0 | 0 | - | 0 |
| vulnparty-js | 11 | 3 | 1 | 0 | 5 | 6 | - | 0 |
| penetration-testing-challenge | 17 | 7 | 2 | 2 | 5 | 5 | - | 0 |
| vulnerable-typescript-app | 24 | 19 | 14 | 7 | 9 | 9 | - | 0 |
| vulnshop | 26 | 21 | 7 | 1 | 5 | 5 | - | 0 |
| multi-tenant-invoicing-vulnerable | 8 | 2 | 1 | 1 | 0 | 0 | - | 0 |
| pantry-lab-node | 21 | 8 | 4 | 2 | 2 | 2 | - | 0 |
| onesie-life | 8 | 4 | 4 | 1 | 2 | 2 | - | 0 |
| DSVPWA | 26 | 8 | 4 | 7 | 2 | 2 | 8 | - |
| VulnWebApp | 33 | 24 | 19 | 14 | 12 | 12 | 0 | - |
| breakableflask | 16 | 8 | 3 | 8 | 11 | 11 | 4 | - |
| hackable | 6 | 2 | 2 | 2 | 3 | 3 | 3 | - |
| lets-be-bad-guys | 16 | 8 | 7 | 7 | 3 | 3 | 2 | - |
| python-insecure-app | 3 | 1 | 1 | 0 | 1 | 2 | 1 | - |
| vulnerable-api | 16 | 6 | 1 | 8 | 1 | 1 | 8 | - |
| faultshop | 31 | 19 | 12 | 8 | 9 | 9 | 6 | - |
| DjanGoat | 31 | 18 | 14 | 10 | 10 | 10 | 15 | - |
| kutt | 3 | 1 | 1 | 1 | 1 | 1 | - | 0 |
| expressCart | 16 | 11 | 8 | 4 | 5 | 7 | - | 0 |
| todos-express-password | 3 | 2 | 2 | 2 | 1 | 1 | - | 0 |
| nestjs-realworld-example-app | 6 | 0 | 0 | 0 | 0 | 0 | - | 0 |
| saas-starter | 4 | 1 | 0 | 0 | 0 | 0 | - | 0 |
| node-typescript-koa-rest | 4 | 3 | 2 | 1 | 0 | 0 | - | 0 |
| fastify-example | 0 | 0 | 0 | 0 | 0 | 0 | - | 0 |
| node-express-mongoose-demo | 4 | 2 | 1 | 1 | 1 | 1 | - | 0 |
| microblog | 2 | 2 | 1 | 1 | 1 | 1 | 0 | - |
| linkding | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - |
| shynet | 1 | 1 | 1 | 0 | 0 | 0 | 0 | - |
| isso | 1 | 0 | 0 | 0 | 0 | 0 | 0 | - |
| flask-todolist | 4 | 1 | 1 | 0 | 1 | 1 | 0 | - |
| full-stack-fastapi-template | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - |
| flaskbb | 3 | 0 | 0 | 0 | 1 | 1 | 0 | - |

CodeQL found more than Sentinel on vulnerable-web-app, vulnparty-js, breakableflask, hackable, python-insecure-app
(extended suite only) and flaskbb; Semgrep and Bandit did on vulnerable-api. Nobody found any of the six issues in nestjs-realworld-example-app.

### Entries found per class

| Class | Entries | Sentinel | Strict | Semgrep | CodeQL | CodeQL ext. | Bandit | njsscan |
|---|---|---|---|---|---|---|---|---|
| sqli | 36 | 28 | 17 | 27 | 20 | 20 | 13 | 0 |
| nosqli | 5 | 5 | 5 | 0 | 2 | 2 | 0 | 0 |
| cmdi | 9 | 5 | 4 | 4 | 6 | 6 | 6 | 0 |
| codei | 6 | 5 | 3 | 6 | 5 | 5 | 4 | 0 |
| template | 3 | 3 | 2 | 1 | 3 | 3 | 0 | 0 |
| deser | 4 | 3 | 3 | 4 | 3 | 3 | 3 | 0 |
| xss | 52 | 20 | 10 | 14 | 17 | 18 | 1 | 4 |
| path | 13 | 7 | 7 | 5 | 11 | 11 | 1 | 0 |
| upload | 5 | 3 | 2 | 1 | 3 | 3 | 0 | 0 |
| ssrf | 11 | 3 | 3 | 1 | 4 | 4 | 0 | 0 |
| redirect | 6 | 5 | 3 | 3 | 5 | 5 | 0 | 0 |
| xxe | 3 | 2 | 1 | 2 | 2 | 2 | 1 | 0 |
| proto | 2 | 1 | 0 | 0 | 2 | 2 | 0 | 0 |
| massassign | 7 | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| access | 51 | 13 | 4 | 1 | 0 | 0 | 0 | 0 |
| authn | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| jwt | 7 | 5 | 5 | 1 | 0 | 0 | 0 | 0 |
| session | 7 | 2 | 2 | 0 | 0 | 1 | 0 | 0 |
| secret | 47 | 33 | 22 | 8 | 0 | 0 | 9 | 0 |
| crypto | 11 | 7 | 6 | 4 | 9 | 9 | 3 | 0 |
| random | 6 | 4 | 4 | 1 | 1 | 1 | 5 | 0 |
| csrf | 16 | 9 | 4 | 9 | 3 | 3 | 0 | 0 |
| cors | 6 | 2 | 2 | 0 | 4 | 4 | 0 | 0 |
| cookie | 19 | 13 | 13 | 9 | 8 | 8 | 0 | 0 |
| debug | 6 | 4 | 4 | 1 | 1 | 1 | 1 | 0 |
| exposure | 38 | 17 | 4 | 1 | 4 | 4 | 0 | 0 |
| logging | 9 | 5 | 0 | 1 | 4 | 6 | 0 | 0 |
| cleartext | 6 | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| redos | 3 | 1 | 0 | 0 | 2 | 2 | 0 | 0 |
| logic | 4 | 0 | 0 | 1 | 0 | 0 | 0 | 0 |
| postmessage | 2 | 0 | 0 | 0 | 1 | 2 | 0 | 0 |

Sentinel is behind at least one other tool on command and code injection, deserialization, path traversal, SSRF, prototype
pollution, crypto, weak randomness, CORS, logging, ReDoS, business logic and `postMessage`. It finds none of the authentication or business-logic entries and 13 of the 51 missing-authorization ones.
In strict mode it also falls behind on SQL injection, XSS and CSRF.

## Set 4: since used to change the rules

The figures below are the first measurement, taken when set 4 was still unseen.

Second measurement, also before any rule was changed because of set 4 (rules of `6fa04f2`,
[run](https://github.com/spideyyy-man/Sentinel/actions/runs/51661419165)): recall 63% (154/243; listed beforehand 61%,
141/232), precision 83% (228/276), 48 false positives, 94 debatable, F1 72. Strict mode: recall 43%, precision 91%, 13
false positives. Rules changed after that (`d918c56` onward) were guided by set 4.

19 deliberately vulnerable applications and 12 maintained applications, libraries and example repositories, none used in
sets 1 to 3 or `docs/real-project-accuracy.md`. The ground truth (232 entries) was committed (`5c7ecb6`) before any tool
was run on them; the rules measured are those of `fed63b3`.
[Workflow run](https://github.com/spideyyy-man/Sentinel/actions/runs/51632344447) (job `Held-out benchmark (set4)`; its
scoreboard predates triage, so it shows unlabelled findings).

### JavaScript / TypeScript

chat.js, vulnerable-nodejs-express-mysql, ivna, crazy-vulnerable-nodejs-application, javascript-ecom-lab, WSGoat,
Damn-Vulnerable-Ecommerce-API, api-auth-lab, vulnerable-nodejs-app; maintained: mdn/express-locallibrary-tutorial,
gothinkster/node-express-realworld-example-app, koajs/examples, socketio/chat-example, expressjs/serve-static,
fastify/demo.

| Tool | Recall, listed beforehand | Recall, with later additions | Precision | False positives | Debatable | F1 |
|---|---|---|---|---|---|---|
| Sentinel | 53% (56/105) | 55% (61/110) | 86% (92/107) | 15 | 38 | 67 |
| Semgrep OSS `p/default` | 14% (15/105) | 19% (21/110) | 24% (22/92) | 70 | 21 | 21 |
| CodeQL code-scanning | 30% (32/105) | 31% (34/110) | 93% (40/43) | 3 | 57 | 46 |
| CodeQL security-extended | 30% (32/105) | 31% (34/110) | 91% (40/44) | 4 | 65 | 46 |
| njsscan | 1% (1/105) | 1% (1/110) | 7% (1/15) | 14 | 0 | 2 |

### Python

flask-webgoat, videvelopers/Vulnerable-Flask-App, extremely-vulnerable-flask-app, vuln_django_play,
karkabou-a-vulnerable-app, vulnerable-fastapi-owasp-lab, Vulnerable-FastAPI, DVFaaS, Damn-Vulnerable-Flask-Application,
Damn-Vulnerable-Blog; maintained: aiohttp-demos, django-locallibrary-tutorial, Flask-SocketIO, quart, fastapi-users,
REST-auth.

| Tool | Recall, listed beforehand | Recall, with later additions | Precision | False positives | Debatable | F1 |
|---|---|---|---|---|---|---|
| Sentinel | 54% (69/127) | 55% (73/133) | 88% (92/104) | 12 | 44 | 68 |
| Semgrep OSS `p/default` | 25% (32/127) | 35% (46/133) | 61% (91/148) | 57 | 59 | 44 |
| CodeQL code-scanning | 26% (33/127) | 31% (41/133) | 92% (57/62) | 5 | 6 | 46 |
| CodeQL security-extended | 28% (35/127) | 33% (44/133) | 92% (61/66) | 5 | 9 | 49 |
| Bandit | 28% (36/127) | 29% (39/133) | 19% (50/261) | 211 | 27 | 23 |

### Both languages

| Tool | Recall, listed beforehand | Recall, with later additions | Precision | False positives | Debatable | F1 |
|---|---|---|---|---|---|---|
| Sentinel | 54% (125/232) | 55% (134/243) | 87% (184/211) | 27 | 82 | 68 |
| Semgrep OSS `p/default` | 20% (47/232) | 28% (67/243) | 47% (113/240) | 127 | 80 | 35 |
| CodeQL code-scanning | 28% (65/232) | 31% (75/243) | 92% (97/105) | 8 | 63 | 46 |
| CodeQL security-extended | 29% (67/232) | 32% (78/243) | 92% (101/110) | 9 | 74 | 48 |

Hard-coded secrets are a class Sentinel reports far more than the others. Without the 33 `secret` entries, recall with
later additions is: Sentinel 53% (111/210), CodeQL extended 37% (78/210), CodeQL 36% (75/210), Semgrep 30% (62/210).

Every tool that was also measured on set 3 found a larger share here, so set 4 is easier code (mostly small teaching
apps). Do not read the move from 30% on set 3 to 55% here as the size of the improvement in Sentinel.

### False positives on the maintained projects

| Sentinel | Semgrep | CodeQL | CodeQL ext. | Bandit | njsscan |
|---|---|---|---|---|---|
| 7 | 89 | 4 | 4 | 196 | 14 |

Most of Bandit's are `assert` statements in one Flask-SocketIO test file.

### Entries found per project

| Project | Entries | Sentinel | Semgrep | CodeQL | CodeQL ext. | Bandit | njsscan |
|---|---|---|---|---|---|---|---|
| chat.js | 9 | 7 | 3 | 6 | 6 | - | 0 |
| vulnerable-nodejs-express-mysql | 7 | 4 | 1 | 1 | 1 | - | 0 |
| ivna | 20 | 14 | 4 | 8 | 8 | - | 0 |
| crazy-vulnerable-nodejs-application | 19 | 11 | 5 | 14 | 14 | - | 1 |
| javascript-ecom-lab | 18 | 9 | 5 | 4 | 4 | - | 0 |
| WSGoat | 9 | 3 | 0 | 1 | 1 | - | 0 |
| Damn-Vulnerable-Ecommerce-API | 19 | 10 | 0 | 0 | 0 | - | 0 |
| api-auth-lab | 1 | 0 | 0 | 0 | 0 | - | 0 |
| vulnerable-nodejs-app | 4 | 1 | 1 | 0 | 0 | - | 0 |
| flask-webgoat | 14 | 8 | 5 | 6 | 6 | 6 | - |
| videvelopers-flask | 18 | 8 | 9 | 9 | 10 | 4 | - |
| extremely-vulnerable-flask-app | 16 | 8 | 6 | 3 | 3 | 4 | - |
| vuln_django_play | 10 | 6 | 6 | 1 | 1 | 0 | - |
| karkabou-a-vulnerable-app | 4 | 2 | 1 | 0 | 0 | 1 | - |
| vulnerable-fastapi-owasp-lab | 16 | 8 | 3 | 7 | 7 | 6 | - |
| Vulnerable-FastAPI | 13 | 8 | 0 | 2 | 2 | 1 | - |
| DVFaaS-Damn-Vulnerable-Functions-as-a-Service | 10 | 4 | 4 | 2 | 2 | 7 | - |
| Damn-Vulnerable-Flask-Application | 6 | 4 | 2 | 3 | 3 | 2 | - |
| Damn-Vulnerable-Blog | 23 | 14 | 9 | 8 | 10 | 7 | - |
| express-locallibrary-tutorial | 0 | 0 | 0 | 0 | 0 | - | 0 |
| node-express-realworld-example-app | 1 | 1 | 0 | 0 | 0 | - | 0 |
| examples | 2 | 0 | 2 | 0 | 0 | - | 0 |
| chat-example | 0 | 0 | 0 | 0 | 0 | - | 0 |
| serve-static | 0 | 0 | 0 | 0 | 0 | - | 0 |
| demo | 1 | 1 | 0 | 0 | 0 | - | 0 |
| aiohttp-demos | 0 | 0 | 0 | 0 | 0 | 0 | - |
| django-locallibrary-tutorial | 1 | 1 | 0 | 0 | 0 | 0 | - |
| Flask-SocketIO | 0 | 0 | 0 | 0 | 0 | 0 | - |
| quart | 1 | 1 | 0 | 0 | 0 | 0 | - |
| fastapi-users | 0 | 0 | 0 | 0 | 0 | 0 | - |
| REST-auth | 1 | 1 | 1 | 0 | 0 | 1 | - |

Another tool found more than Sentinel on crazy-vulnerable-nodejs-application, videvelopers/Vulnerable-Flask-App, DVFaaS
and koajs/examples.

### Entries found per class

| Class | Entries | Sentinel | Semgrep | CodeQL | CodeQL ext. | Bandit | njsscan |
|---|---|---|---|---|---|---|---|
| sqli | 18 | 15 | 10 | 12 | 12 | 10 | 0 |
| nosqli | 10 | 9 | 0 | 4 | 4 | 0 | 0 |
| cmdi | 9 | 9 | 9 | 8 | 9 | 6 | 0 |
| codei | 3 | 3 | 3 | 3 | 3 | 1 | 0 |
| template | 5 | 4 | 4 | 5 | 5 | 0 | 0 |
| deser | 6 | 5 | 6 | 4 | 4 | 5 | 0 |
| xss | 24 | 11 | 10 | 6 | 6 | 0 | 1 |
| path | 7 | 5 | 4 | 5 | 5 | 0 | 0 |
| upload | 1 | 1 | 0 | 1 | 1 | 0 | 0 |
| ssrf | 6 | 3 | 2 | 3 | 3 | 1 | 0 |
| redirect | 4 | 3 | 1 | 4 | 4 | 0 | 0 |
| xxe | 3 | 2 | 0 | 1 | 1 | 1 | 0 |
| headerinj | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| proto | 1 | 1 | 0 | 1 | 1 | 0 | 0 |
| massassign | 5 | 2 | 0 | 0 | 0 | 0 | 0 |
| access | 34 | 12 | 0 | 1 | 1 | 0 | 0 |
| authn | 6 | 0 | 0 | 0 | 0 | 1 | 0 |
| jwt | 4 | 3 | 2 | 1 | 1 | 1 | 0 |
| session | 4 | 3 | 0 | 0 | 0 | 0 | 0 |
| secret | 33 | 23 | 5 | 0 | 0 | 9 | 0 |
| crypto | 3 | 2 | 2 | 2 | 3 | 2 | 0 |
| csrf | 7 | 1 | 4 | 2 | 2 | 0 | 0 |
| cors | 3 | 1 | 1 | 0 | 0 | 0 | 0 |
| cookie | 6 | 3 | 3 | 3 | 3 | 0 | 0 |
| debug | 5 | 4 | 1 | 2 | 2 | 2 | 0 |
| exposure | 13 | 3 | 0 | 3 | 3 | 0 | 0 |
| logging | 7 | 4 | 0 | 1 | 2 | 0 | 0 |
| cleartext | 7 | 0 | 0 | 0 | 0 | 0 | 0 |
| redos | 2 | 1 | 0 | 2 | 2 | 0 | 0 |
| dos | 3 | 0 | 0 | 1 | 1 | 0 | 0 |
| logic | 3 | 1 | 0 | 0 | 0 | 0 | 0 |

## Set 3: since used to change the rules

The figures below are the first measurement, taken when set 3 was still unseen. False positives found on it were fixed
afterwards (see `grid-python.md`).

17 deliberately vulnerable applications and 6 maintained projects, none used in set 1, set 2,
`docs/real-project-accuracy.md` or the evaluation datasets. The ground truth was committed (`5eedacc`) before any tool
was run on them; the rules measured are those of `f6faf19`.
[Workflow run](https://github.com/spideyyy-man/Sentinel/actions/runs/51594069479) (job `Held-out benchmark (set3)`; its
scoreboard predates triage, so it shows unlabelled findings).

### JavaScript / TypeScript

vulnerable-app, vulnerable-app-nodejs-express, node-api-goat, vulnerable-aws-koa-app, brokencrystals, HackMEAN,
nodejs-websocket-sqli, shopease-security-training; maintained: expressjs/session, expressjs/multer, koajs/router.

| Tool | Recall, listed beforehand | Recall, with later additions | Precision | False positives | Debatable | F1 |
|---|---|---|---|---|---|---|
| Sentinel | 22% (42/194) | 27% (54/202) | 80% (71/89) | 18 | 50 | 40 |
| Semgrep OSS `p/default` | 10% (20/194) | 12% (24/202) | 65% (33/51) | 18 | 25 | 20 |
| CodeQL code-scanning | 18% (35/194) | 21% (42/202) | 82% (51/62) | 11 | 49 | 33 |
| CodeQL security-extended | 20% (39/194) | 23% (46/202) | 76% (58/76) | 18 | 65 | 35 |
| njsscan | 0% (0/194) | 0% (0/202) | n/a | 0 | 0 | 0 |

### Python

ThreatByte, Tiredful-API, Vulnerable-API-App, vulnerable-django-app, HeadPage, Vulnerable_Tornado_App, FernbachAPI,
vuln-shop, fastapi-owasp-api-security-top10; maintained: uvicorn, waitress, flasky.

| Tool | Recall, listed beforehand | Recall, with later additions | Precision | False positives | Debatable | F1 |
|---|---|---|---|---|---|---|
| Sentinel | 30% (36/119) | 34% (42/122) | 62% (47/76) | 29 | 17 | 44 |
| Semgrep OSS `p/default` | 24% (28/119) | 30% (36/122) | 57% (47/82) | 35 | 25 | 39 |
| CodeQL code-scanning | 22% (26/119) | 24% (29/122) | 88% (30/34) | 4 | 4 | 37 |
| CodeQL security-extended | 22% (26/119) | 24% (29/122) | 88% (30/34) | 4 | 6 | 37 |
| Bandit | 19% (23/119) | 20% (24/122) | 31% (24/78) | 54 | 5 | 24 |

### Both languages

| Tool | Recall, listed beforehand | Recall, with later additions | Precision | False positives | Debatable | F1 |
|---|---|---|---|---|---|---|
| Sentinel | 25% (78/313) | 30% (96/324) | 72% (118/165) | 47 | 67 | 42 |
| Semgrep OSS `p/default` | 15% (48/313) | 19% (60/324) | 60% (80/133) | 53 | 50 | 28 |
| CodeQL code-scanning | 19% (61/313) | 22% (71/324) | 84% (81/96) | 15 | 53 | 35 |
| CodeQL security-extended | 21% (65/313) | 23% (75/324) | 80% (88/110) | 22 | 71 | 36 |

brokencrystals holds 86 of the 324 entries. Without it, recall with additions is: Sentinel 30% (71/238), CodeQL extended
24% (56/238), CodeQL 22% (52/238), Semgrep 18% (44/238); precision: Sentinel 69%, CodeQL 83%, CodeQL extended 77%,
Semgrep 53%. The order does not change.

### False positives on the maintained projects

| Sentinel | Semgrep | CodeQL | CodeQL ext. | Bandit | njsscan |
|---|---|---|---|---|---|
| 20 | 11 | 3 | 4 | 43 | 0 |

9 of Sentinel's 20 are missing-authorization findings on the example routes in koajs/router's `recipes/`, which have no
notion of authentication. Read as debatable instead, it would have 11.

### Entries found per project

| Project | Entries | Sentinel | Semgrep | CodeQL | CodeQL ext. | Bandit | njsscan |
|---|---|---|---|---|---|---|---|
| vulnerable-app | 8 | 1 | 1 | 3 | 4 | - | 0 |
| vulnerable-app-nodejs-express | 7 | 5 | 2 | 2 | 2 | - | 0 |
| node-api-goat | 7 | 4 | 5 | 6 | 6 | - | 0 |
| vulnerable-aws-koa-app | 23 | 0 | 0 | 3 | 6 | - | 0 |
| brokencrystals | 86 | 25 | 16 | 19 | 19 | - | 0 |
| HackMEAN | 26 | 9 | 0 | 5 | 5 | - | 0 |
| nodejs-websocket-sqli | 7 | 1 | 0 | 0 | 0 | - | 0 |
| shopease-security-training | 37 | 8 | 0 | 4 | 4 | - | 0 |
| ThreatByte | 21 | 7 | 4 | 5 | 5 | 4 | - |
| Tiredful-API | 12 | 6 | 3 | 3 | 3 | 3 | - |
| Vulnerable-API-App | 13 | 3 | 3 | 3 | 3 | 2 | - |
| vulnerable-django-app | 10 | 6 | 5 | 2 | 2 | 4 | - |
| HeadPage | 24 | 12 | 10 | 8 | 8 | 8 | - |
| Vulnerable_Tornado_App | 13 | 0 | 3 | 4 | 4 | 0 | - |
| FernbachAPI | 17 | 2 | 6 | 3 | 3 | 0 | - |
| vuln-shop | 8 | 3 | 1 | 0 | 0 | 2 | - |
| fastapi-owasp-api-security-top10 | 1 | 1 | 0 | 0 | 0 | 0 | - |
| session | 0 | 0 | 0 | 0 | 0 | - | 0 |
| multer | 0 | 0 | 0 | 0 | 0 | - | 0 |
| router | 1 | 1 | 0 | 0 | 0 | - | 0 |
| uvicorn | 0 | 0 | 0 | 0 | 0 | 0 | - |
| waitress | 0 | 0 | 0 | 0 | 0 | 0 | - |
| flasky | 3 | 2 | 1 | 1 | 1 | 1 | - |

### Entries found per class

| Class | Entries | Sentinel | Semgrep | CodeQL | CodeQL ext. | Bandit | njsscan |
|---|---|---|---|---|---|---|---|
| sqli | 17 | 13 | 9 | 8 | 8 | 8 | 0 |
| nosqli | 7 | 6 | 0 | 7 | 7 | 0 | 0 |
| cmdi | 12 | 8 | 9 | 9 | 9 | 5 | 0 |
| codei | 3 | 3 | 3 | 2 | 2 | 1 | 0 |
| template | 3 | 0 | 1 | 3 | 3 | 0 | 0 |
| deser | 1 | 1 | 1 | 1 | 1 | 0 | 0 |
| xss | 21 | 9 | 7 | 7 | 7 | 0 | 0 |
| path | 12 | 6 | 3 | 9 | 9 | 0 | 0 |
| upload | 4 | 0 | 0 | 0 | 0 | 0 | 0 |
| ssrf | 10 | 4 | 1 | 5 | 5 | 0 | 0 |
| redirect | 5 | 2 | 3 | 3 | 3 | 0 | 0 |
| xxe | 2 | 0 | 2 | 1 | 1 | 0 | 0 |
| xpath | 3 | 0 | 0 | 1 | 1 | 0 | 0 |
| ldapi | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| headerinj | 2 | 0 | 1 | 1 | 1 | 0 | 0 |
| proto | 4 | 0 | 2 | 1 | 1 | 0 | 0 |
| massassign | 7 | 0 | 0 | 0 | 0 | 0 | 0 |
| access | 66 | 6 | 1 | 0 | 0 | 0 | 0 |
| authn | 5 | 1 | 0 | 0 | 0 | 0 | 0 |
| jwt | 12 | 0 | 0 | 0 | 0 | 0 | 0 |
| session | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| secret | 39 | 16 | 6 | 0 | 0 | 6 | 0 |
| crypto | 5 | 3 | 3 | 4 | 4 | 3 | 0 |
| csrf | 8 | 0 | 5 | 1 | 1 | 0 | 0 |
| cookie | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| debug | 7 | 4 | 2 | 2 | 2 | 1 | 0 |
| exposure | 34 | 10 | 1 | 5 | 5 | 0 | 0 |
| logging | 12 | 0 | 0 | 1 | 5 | 0 | 0 |
| cleartext | 7 | 4 | 0 | 0 | 0 | 0 | 0 |
| dos | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| logic | 8 | 0 | 0 | 0 | 0 | 0 | 0 |

Sentinel found nothing on vulnerable-aws-koa-app (CodeQL extended 6) and Vulnerable_Tornado_App (4), and nothing in the
template (CodeQL 3), CSRF (Semgrep 5 of 8), XXE (Semgrep 2), XPath, header injection, prototype pollution (Semgrep 2),
logging (CodeQL extended 5), upload, JWT, mass assignment, session, cookie, DoS and business-logic classes. It trails on
path traversal (6 against CodeQL's 9), SSRF (4 against 5) and on FernbachAPI (2 against Semgrep's 6). Missing
authorization is the largest gap: 6 of 66. Its most frequent false positives: an authorization check reported missing
on routes that have one or are public by design, autoescaped Django templates, and CSRF on apps that change no
cookie-authenticated state.

## Set 2: since used to change the rules

The figures below were measured before those changes, on projects not seen at the time. The Python results of sets 1 and 2
have since been used to change the engine (see [why-not-100.md](why-not-100.md)).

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

- **Projects and commits:** `targets.txt` in `evaluation/benchmark/` (set 1), `set2/` and `set3/` to `set9/`
  below it.
  Fetched at pinned commits and only read, never installed or run.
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
  `node evaluation/benchmark/score.mjs <reports>` reproduces the tables (`BENCH_SET=set2` to `set6` for the others;
  `BENCH_STRICT=1` scores Sentinel's strict mode,
  `BENCH_EXCLUDE=<project>` leaves a project out).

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

For set 3, triage added 11 entries, gave 28 entries more locations or CWEs, and labelled 171 locations false and 121
debatable. It was done on rows stripped of tool and rule names. Semgrep tags some SQL injection findings CWE-915; those
were credited through the entry's CWE list.

## Limits

- Set 6, second review: another AI assistant judged 80 of the 730 triaged rows, picked at random, without seeing the
  first verdicts. They agreed on 68 (85%, kappa 0.71). Nothing the first called real was called false; 6 it called false
  were called real (5 of them raw values in log lines, 1 an open redirect). The verdicts and scores were left as they
  were, so precision on set 6 may be slightly understated.
- Set 6: one AI assistant wrote the ground truth and did the triage; no second person had reviewed either when these
  figures were written. It had read the Method and Limits sections of this file, not the rule code, the tests, the
  per-class tables or earlier triage.
  Large files were read with blank lines and comments removed and long lines cut.
- Set 6 triage was done on rows stripped of tool and rule names and of how many tools reported them, before the
  scoreboard was opened, but the class of a finding can still hint at its source. Triage added 6 entries, gave 26 entries
  more locations or CWEs, and labelled 499 locations false and 147 debatable. The recall column "listed beforehand" does
  not depend on it.
- Set 6 judgements that move the numbers: import lines and assertions count as false, which costs Bandit and Semgrep
  most; listening on all interfaces, sample passwords and account names in logs are debatable; raw request values in a log
  count as real. Passwords in the test files `tests.py` of snappass and pinry count as false for every tool, because the
  filter for test folders does not cover that file name.
- Set 5: one AI assistant wrote the ground truth and did the triage; no second person reviewed either. Before writing it
  had read this file, which lists the classes Sentinel was weak on, and the title of one rule commit (not rule code,
  `why-not-100.md` or the grid documents). Files were read with blank lines, imports and comments removed and long lines
  cut, the large maintained applications only in part, and some vulnerable projects' own answer keys were used.
- Set 5 triage was done on rows stripped of tool and rule names, but it was not fully blind: the class of a finding can
  hint at its source, and the assistant had by accident seen some Sentinel rule names from runs on sets 1 to 3. Triage
  added 22 entries (13 of them in maintained projects), gave 52 entries more locations or CWEs, and labelled 605
  locations false and 499 debatable. The recall column "listed beforehand" does not depend on it.
- Set 5 judgements that move the numbers: in line with the ground truth, raw error text returned to the client and raw
  request values in a log count as real; staff-only object injection into a query and a request body written to the log
  are debatable. Several "maintained" projects are starter or example applications with real flaws of their own, and
  expressCart dominates the false positives.
- Set 4: one AI assistant wrote the ground truth and did the triage; no second person reviewed either. Before writing it
  had read this file, which lists the classes Sentinel was weak on (not rule code, `why-not-100.md` or the grid
  documents). Source files were read with blank lines, brace-only lines and imports removed and long lines cut.
- Set 4 triage was done on rows stripped of tool and rule names, but it was not fully blind: the assistant had already
  seen the scoreboard from before triage and a few rows that named tools, and the class of a finding can hint at its
  source. Triage added 11 entries, gave 24 entries more locations, and labelled 376 locations false and 176 debatable.
- Set 4 judgements that move the numbers: hard-coded or fallback signing keys in maintained applications count as real,
  the same keys in `examples/` folders are debatable.
- Set 3: one AI assistant wrote the ground truth and did the triage. Before writing it had read this file, which lists
  the classes Sentinel was weak on, and recent commit titles (not rule code or `why-not-100.md`). Large source files
  were read with comments and blank lines removed and long lines cut.
- Set 3: one ground-truth line range was wrong (the hard-coded tokens in brokencrystals `app.controller.ts`). It was
  corrected at triage, so only the "with later additions" column credits it.

- Sets 1 and 2: one AI assistant wrote both ground truths and did all triage; no second person reviewed them. It also read the titles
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
- Any rule written from the set-6 misses or false positives contaminates set 6 too. Measure the next change on new
  projects.
