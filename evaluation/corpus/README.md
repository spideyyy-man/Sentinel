# False-alarm corpus

120 maintained web apps (72 JS/TS, 48 Python) that no rule had been written against. A script picked them: GitHub topic
searches (60 to 20,000 stars, pushed after 2026-09-15, under 60 MB, not archived, not a fork), names and descriptions that
suggest a library or a teaching project removed, a server framework among the dependencies, then a seeded shuffle with at
most one project per owner and language. No scan result was looked at while picking.

- `practice.txt` (70): rules may be improved on these.
- `hidden.txt` (50): scanned only after the rules are frozen, to show whether an improvement carries over.

Run: `gh workflow run clean-release-validation.yml --ref <branch> -f only=corpus` (or `-f only=corpus-hidden`).

Findings judged to be real are counted, never listed here: these projects are in use.
