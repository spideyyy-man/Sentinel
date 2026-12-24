# Review mode

Scans a local folder and reports findings that are **new** compared with a baseline. The reviewed code is read, never executed or checked out.

```
npm run sentinel -- review <folder> [--base <git-ref> | --baseline <file>] [--save <file>]
    [--fail-on critical|high|medium|low|none] [--suppressions <file>] [--strict]
    [--markdown <file>] [--sarif <file>] [--online]
```

`sentinel review ...` works the same when the package bin is linked. Paths are relative to where you run the command.

## Examples

```
sentinel review . --base origin/main --markdown review.md --sarif review.sarif
sentinel review . --save ../baseline.json
sentinel review . --baseline ../baseline.json --fail-on medium
```

Without `--base` or `--baseline`, every finding is new.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | No new, unsuppressed findings at or above `--fail-on` (default `high`) |
| 1 | At least one such finding |
| 2 | The scan was incomplete (parse failure, engine failure, size limit, unsupported language, no analyzable files). Takes precedence over 1 |
| 3 | Usage, setup or scanner error |

## How findings are matched

A fingerprint is built from the file, rule, title and the text of the flagged line, not the line number. Moving code within a file keeps it "unchanged". Editing the flagged line or renaming the file shows as one fixed and one new. Identical copies are counted, so a second copy is new.

## Suppressions

```json
{
  "suppressions": [
    { "fingerprint": "<from the report>", "reason": "Test fixture", "expires": "2027-01-31" },
    { "path": "examples/", "rule": "<rule or CWE id>", "reason": "Not shipped" }
  ]
}
```

`reason` is required, plus `fingerprint` or `path` (a trailing `/` matches a directory). `expires` is inclusive (UTC). Suppressed findings are counted and listed with their reason; they only stop affecting the gate.

Which `.sentinel.json` applies:

- `--base`: the one at that ref.
- `--baseline`: the one stored in the baseline when it was saved.
- Neither: the one in the folder, which the report states.
- `--suppressions <file>` overrides these.

A differing `.sentinel.json` in the change under review is reported and not applied. In CI, keep baselines and suppression files where the change under review cannot edit them.

## Scope and limits

- Static analysis only. No findings does not prove the code is secure.
- Offline by default: dependency advisories need `--online`, and then an incomplete lookup exits 2.
- External Semgrep/Gitleaks binaries are not used, so results do not vary between machines.
- Symlinks are not followed. Dependency and build folders (`node_modules`, `dist`, `build`, `vendor` and similar), binaries and minified bundles are not scanned.
- With `--base`, untracked local files (for example `.env`) count as new.

## Pull request review on GitHub

The composite action at the repository root runs review mode on a pull request, comparing its head with the merge base. It posts one summary comment (updated on each push), comments inline on new findings that sit on added lines (at most 30 per run), and fails the check by exit code (table above).

Add `.github/workflows/sentinel.yml` to the repository to be reviewed:

```yaml
name: Sentinel review
on: pull_request
permissions:
  contents: read
  pull-requests: write
concurrency:
  group: sentinel-${{ github.event.pull_request.number }}
  cancel-in-progress: true
jobs:
  review:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          fetch-depth: 0
          persist-credentials: false
      - uses: spideyyy-man/Sentinel@<full commit SHA that contains action.yml>
        with:
          fail-on: high   # critical | high | medium | low | none
          strict: false   # true: high-confidence findings only
```

`ref` and `fetch-depth: 0` are required; the action refuses to run otherwise.

### Security

- Use `pull_request`, never `pull_request_target`; the action rejects other events.
- Pull request code is only read. Dependencies are installed for Sentinel itself, in the action's own checkout.
- Do not reference the action as `uses: ./` in a workflow that runs on pull requests: that would execute the pull request's copy.
- The only credential is the built-in `GITHUB_TOKEN`. It is not passed to the scanner process.
- Finding titles and paths are escaped, so they cannot mention users or add links.
- Suppressions come from the merge base's `.sentinel.json`. A change to that file in the pull request is reported, not applied.
- A pull request can edit the workflow file itself. Require review for `.github/workflows/` (for example with CODEOWNERS) if the check must be enforceable.

### Limits

- Pull requests from forks get a read-only token: nothing is posted, the report is in the job summary and the check still passes or fails.
- An incomplete scan (exit 2), including a repository with a language Sentinel does not analyze, fails the check even with `fail-on: none`.
- Inline comments are not removed or resolved when a finding is fixed; the summary lists it as fixed.
- Dependency advisories are not queried (no `--online`).

## Strict mode

`--strict` reports and gates on high-confidence findings only. Saved baselines still hold every finding.

On benchmark set 5 (34 projects, measured before any rule was tuned on them; the filter was chosen on sets 1-3):

| | Precision | False positives | Recall |
|---|---|---|---|
| Normal | 76% | 96 | 52% |
| Strict | 86% | 28 | 32% |
| CodeQL default | 78% | 42 | 30% |
| CodeQL security-extended | 71% | 68 | 31% |

Strict mode is not 100% accurate, and it misses more real issues than normal mode.
