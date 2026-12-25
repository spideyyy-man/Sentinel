# False-alarm corpus

120 maintained web apps (72 JS/TS, 48 Python) that no rule had been written against. A script picked them: GitHub topic
searches (60 to 20,000 stars, pushed after 2026-09-15, under 60 MB, not archived, not a fork), names and descriptions that
suggest a library or a teaching project removed, a server framework among the dependencies, then a seeded shuffle with at
most one project per owner and language. No scan result was looked at while picking.

- `practice.txt` (70): rules may be improved on these.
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
