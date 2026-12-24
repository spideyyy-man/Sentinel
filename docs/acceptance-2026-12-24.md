# Acceptance record — 2026-12-24

Verdict: **CONDITIONALLY ACCEPTED** (development branch; not merged, not released).

| Field | Value |
|---|---|
| Commit tested | a12e049ab3d8e6743705ceeb7c1710c9ffbece4f |
| Run | https://github.com/spideyyy-man/Sentinel/actions/runs/51506097816 |
| Environment | GitHub-hosted ubuntu-24.04 and windows-2025, Node 22.23.4, Bun 1.4.5 |
| Commands | `npm run ci:verify`, `scripts/ci-evidence.mjs smoke`, offline `npm run eval` |

| Check | Result |
|---|---|
| Typecheck, tests, build, repeat build (Linux) | VERIFIED PASS: 272/272 |
| Same (Windows) | VERIFIED PASS: 271 passed, 1 skipped (POSIX-only fake native scanner test) |
| Start, health, status, stop, port conflict | VERIFIED PASS; Windows start about 0.95 s warm, 3 cycles |
| Synthetic scanner evaluation | VERIFIED PASS: 0 FP, 0 FN (39 positives; held-out 8). Small synthetic sets, not real-project accuracy |
| Narrow-screen layout | INCONCLUSIVE: headless screenshot appears cropped, possibly by minimum window width |
| Motion, reduced motion, screen reader | NOT TESTED |
| Semgrep and Gitleaks with the real binaries | NOT TESTED |
| Performance and large projects | NOT TESTED |
| Native Windows post-reboot acceptance | BLOCKED: needs owner |

## Known remaining issues
- Some scan, finding and report handlers call storage outside `try`; a storage rejection can crash the process.
- With `trust proxy` 1 and no proxy, `X-Forwarded-For` rotation evades per-IP limits.
- Cleanup and restore do not count a scan that is still being ingested.
- Without Semgrep and Gitleaks installed, scans stay `partial`, so verification never reads `current`.
- Automatic reassessment stays manual. The verification badge is on the overview screen only.
