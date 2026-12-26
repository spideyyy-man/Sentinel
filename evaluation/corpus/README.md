# False-alarm corpus

120 maintained web apps (72 JS/TS, 48 Python) that no rule had been written against. A script picked them: GitHub topic
searches (60 to 20,000 stars, pushed after 2026-09-15, under 60 MB, not archived, not a fork), names and descriptions that
suggest a library or a teaching project removed, a server framework among the dependencies, then a seeded shuffle with at
most one project per owner and language. No scan result was looked at while picking.

- `practice.txt` (120, 70 at first): rules may be improved on these.
- `hidden.txt` (50): scanned only after the rules are frozen, to show whether an improvement carries over.

Run: `gh workflow run clean-release-validation.yml --ref <branch> -f only=corpus` (or `-f only=corpus-hidden`).

Findings judged to be real are counted, never listed here: these projects are in use.

## How the hidden part is judged (written before it was scanned)

1. Two versions scan `hidden.txt`: the rules before this round (`96a4fb7`) and the frozen rules.
2. Counted for each: all findings, high-confidence findings, projects with findings, median per project.
3. From each version, up to 6 findings per project are drawn with a fixed seed and pooled. Reviewers see project, place,
   rule and title, but not which version reported it, its confidence, or that there are two versions.
4. Verdicts: `tp` a real weakness or secret in shipped code; `debatable` true but only advice or dependent on deployment;
   `fp` wrong, unreachable, already guarded, or in tests, examples and documentation. A fifth is judged by a second
   reviewer to measure agreement.
5. Reported: the share of tp, and of tp plus debatable, per version, overall and for high confidence, averaged so that every
   project counts the same. Real findings of the older rules that the frozen rules no longer report are counted as lost.
6. Whatever comes out is published here. Rules are not changed on the hidden part; after this it is used up.

## Result on the hidden part (2026-12-25, rules `691b83b`)

| | Practice, before | Practice, after | Hidden, before | Hidden, after |
|---|---|---|---|---|
| Findings | 2,647 | 454 | 2,687 | 1,837 |
| High confidence | 1,010 | 169 | 1,249 | 919 |
| Projects with findings | 66 of 70 | 58 of 70 | 49 of 50 | 45 of 50 |
| Median per project | 14 | 3 | 17 | 10 |

Blind verdicts on the hidden part, 330 findings, every project counted the same (95% interval over projects):

| | Judged | tp | tp or debatable |
|---|---|---|---|
| Before, all | 257 | 2% (0-5%) | 20% (12-28%) |
| After, all | 229 | 4% (1-8%) | 25% (16-34%) |
| Before, high confidence | 113 | 2% (0-4%) | 24% (13-37%) |
| After, high confidence | 73 | 8% (1-16%) | 19% (7-33%) |

- The gain on the practice part (83% fewer findings) mostly did not carry over (32% fewer).
- The intervals overlap: the sample does not show that the share of real findings improved.
- On maintained apps most findings are still false alarms, in high confidence too. All 7 real findings of the older rules in
  the sample are still reported; 5 of 43 debatable ones are gone.
- What is left is mostly: records shared by a whole company or team reported as missing ownership checks, HTML built from
  constants or already escaped values, input validated by a framework or middleware the engine does not recognise, and
  invented values in demo and test code.
- The second reviewer gave the same verdict on 70 of 70. All reviewers were the same AI model, so they can share mistakes,
  and no person has checked the verdicts. That they kept to their own lists is their own statement; no log confirms it.
- Correction during judging: sources of two projects were first incomplete; their rows were judged after this was repaired.
  A file check covered 48 of the 50 projects; one further project still lacked 10 of its 253 code files.

The hidden part is used up. The next change needs newly picked projects.

## Second hidden part (written 2026-12-26, before it was scanned)

The used-up 50 projects moved to `practice.txt` (now 120), and rules were improved on them. `hidden.txt` holds 50 new ones
(30 JS/TS, 20 Python): same pool and filters, a new seed, no owner that was in either part before. The filters let some
libraries and teaching projects through; they stay in, since removing them by hand would be a choice.

Compared are the rules `691b83b` and the frozen rules of this commit, judged as described above. Nothing is changed on this
part either; the result is published whatever it is.

### Result (2026-12-26, rules `11c58dc`)

| | Before (`691b83b`) | After |
|---|---|---|
| Findings | 876 | 700 |
| High confidence | 191 | 190 |
| Projects with findings | 40 of 50 | 40 of 50 |
| Median per project | 6 | 6 |

Blind verdicts on 198 sampled findings, every project counted the same (95% interval over projects):

| | Judged | tp | tp or debatable |
|---|---|---|---|
| Before, all | 190 | 6% (3-11%) | 35% (25-47%) |
| After, all | 190 | 7% (3-12%) | 36% (26-47%) |
| Before, high confidence | 63 | 14% (2-27%) | 33% (18-50%) |
| After, high confidence | 65 | 14% (2-27%) | 33% (18-51%) |

- No measurable gain in accuracy. The 20% fewer findings are nearly all one rule (HTML built in browser code, 245 to 88), and
  the rest of the change made on the first hidden part did not show here.
- Nothing real was lost: all 13 real and 49 debatable findings of the older rules in the sample are still reported.
- 182 of the 198 sampled findings come from both versions, so the sample says little about the findings that disappeared.
- About two in three findings on maintained apps are still wrong. Most often: stand-in passwords and keys, text already escaped
  before it reaches the page, and file names already checked or made by the server.
- The second reviewer gave the same verdict on 36 of 39. The limits named above hold here too: one AI model judged everything,
  and no person has checked it. The sources given to the reviewers lacked `.lock` files; the two findings about a missing
  lockfile were checked against the repositories and hold.

This part is used up as well.
