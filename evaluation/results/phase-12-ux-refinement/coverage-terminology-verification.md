# Sentinel Phase 12 UX Refinement — Coverage Terminology & Zero-Finding Verification

## 1. Central Terminology Mapping (`src/utils/coverageTerminology.ts`)

All ambiguous coverage tokens (`V1 Full`, bare `Partial`, bare `Scope`) were replaced across the frontend with deterministic, human-readable terminology backed by explanatory tooltips (`title` attributes and contextual descriptions).

### Threat Perspective Coverage Labels

| Raw Engine Status | Previous UI Label | New Compact Chip Label | New Full Descriptive Label | Tooltip Explanation |
|---|---|---|---|---|
| `Evaluated` | `V1 Full` | `V1 rules` | `Full coverage within current V1 supported rules` | Explains implemented/total V1 categories evaluated and that runtime/DAST behavior is outside static V1 scope. |
| `Partial (V1 Scope)` | `Partial` | `Partial scope` | `Partial coverage — some categories not evaluated` | States exact implemented/total category count and highlights unevaluated categories. |
| `Skipped for Mode` | `Scope` | `Outside scope` | `Not tested — outside selected scan scope` | Explains the category was excluded by the chosen scan scope (`frontend` vs `backend`). |
| `Not Tested` | `Not Tested` | `Not tested` | `Not tested` | Explains no applicable V1 engine ran for this perspective. |

### Engine Execution Status Labels

| Raw Engine Status | New Human-Readable Label | Tooltip |
|---|---|---|
| `executed` | `Full coverage (V1 rules)` | Engine ran across applicable supported files using its current V1 rule set. |
| `partial` | `Partial coverage` | Engine completed with partial coverage — some files, rules, or sub-analyzers were not evaluated. |
| `unavailable` | `Not tested (unavailable)` | Optional external tool or binary is unavailable in this environment; its checks were not evaluated. |
| `skipped` | `Not tested (outside scope)` | Engine was intentionally skipped because it fell outside the selected language or scan scope. |
| `failed` | `Analysis incomplete (failed)` | Engine encountered an error before finishing; findings from this engine may be incomplete. |

### Scan Completion States (`ScanningOverlay.tsx` + `App.tsx`)

| Scan Terminal State | Heading | Behavior |
|---|---|---|
| `completed` (full engine coverage) | `Analysis complete` | Brief 650ms transition (`0ms` under `prefers-reduced-motion: reduce`), `opacity-95` readable status, non-blocking `Open Overview` button. |
| `completed` / `partial` (with partial/unavailable engines) | `Completed with partial coverage` | Explicitly surfaces partial coverage in the completion banner without masking status text. |
| `cancelled` | `Scan cancelled` | Truthful cancellation state with `aria-live="polite"`. |
| `failed` / `interrupted` | `Analysis failed` / `Analysis incomplete` | Non-blocking error/recovery state. |

## 2. Verification Checks

- **Zero ambiguous `"V1 Full"` occurrences**: Verified via automated DOM inspection across all 6 viewports (`1440×900`, `1364×636`, `1364×678`, `1280×720`, `768×1024`, `390×844`) and all 4 primary screens (`Home`, `Security Overview`, `Threat Detail`, `Finding Registry`) — `hasV1Full: false` in 24/24 combinations.
- **Unique Findings vs. Perspective Mappings**: Verified across all 4 built-in samples + `nova-commerce-fixture` (`finding-count-consistency-report.json`: `allConsistent: true`). For example, `nova-commerce-fixture` displays `46 unique findings` alongside `(147 perspective mappings across 6 lenses)` and never presents `147` as the unique vulnerability count.
- **Zero-Finding Scope Disclosure (`after-secure-zero-findings-1440x900.png`)**: Verified on `Express Secure API (js-secure-express-api)` in both the Overview Analytics Dock and Finding Registry:
  - Headline: `0 security findings matched evaluated V1 static checks`
  - Scanned scope: `9 supported source files analyzed out of 9 seen · Mode: fullstack`
  - Executed engines (`5`): Babel TypeScript/JSX AST & App-Context Analyzer, Bounded Cross-File Source-to-Sink & AuthZ Engine, Config/Secret/Container Analyzer, Contextual Security Configuration & Relationship Analyzer, OSV.dev Dependency Intelligence — each labeled `Full coverage (V1 rules)`.
  - Skipped/Unavailable engines (`1`): `External Semgrep / Gitleaks CLI Binaries — Not tested (unavailable)`.
  - Outside Static Scope: Lists `Infrastructure Threats (5/6)`, `Data Threats (5/6)`, and `Supply Chain Threats (5/6)` as `Partial coverage — some categories not evaluated`.
  - Explicit non-immunity reminder explaining zero static findings does not guarantee complete security.
- **Unit Test Coverage**: `src/utils/coverageTerminology.test.ts` verifies all terminology mappings, finding-count consistency math, zero-finding disclosures, and pagination invariants.
