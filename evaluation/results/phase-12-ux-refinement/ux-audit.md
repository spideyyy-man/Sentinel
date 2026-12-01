# Sentinel — Phase 12 UX Refinement & Security Information Clarity Audit

Date: 2026-11-29
Baseline: Post-Phase 12 Sentinel build (`http://localhost:3000`)
Audited Viewports: `1364×636` (primary reference recording viewport), `1440×900`, `1364×678`, `1280×720`, `768×1024`, `390×844`

## 1. Entrance Screen Hierarchy (`src/components/HomeIntakeScreen.tsx`)
- **Observed at `1364×636` (`before-home-1364x636.png`)**:
  - The primary CTA button (`Analyse my project`) and secondary `Scan test fixture` button are pushed completely below the fold at `636px` height.
  - The right-column `Application Architecture Model` caption box is clipped along the bottom viewport edge (`...runtime firewall.` cut off).
  - `Project Language` and `Scan Scope` stack as two full-width blocks plus a long scope description paragraph, consuming ~210px of vertical height inside the intake form.
- **Refinement Plan**:
  - Group `Project Language` and `Scan Scope` into a compact, scannable `Scan Configuration` row (side-by-side compact controls or collapsible detail note with active summary) without shrinking readable body or button text.
  - Keep a sticky/always-visible primary action footer inside the intake panel so Project Source, Language, Scan Scope, and `Analyse my project` are all immediately reachable above the fold at `1364×636`.
  - Constrain the right-column 3D caption offset so it never clips at `636px` height while preserving the prominent 3D security container.

## 2. Engine Coverage & Zero-Finding Transparency (`src/utils/coverageTerminology.ts`, `SecurityOverviewScreen.tsx`, `ClassificationDetailScreen.tsx`, `FindingRegistryScreen.tsx`)
- **Observed (`before-overview-1364x636.png`, `before-classification-1440x900.png`)**:
  - Perspective chips render cryptic shorthand tokens: `V1 Full`, `Partial`, and `Scope`.
  - Threat detail 3D viewport badge renders bare `Evaluated` without explaining V1 static boundaries.
  - Engine logs show raw enum words (`executed`, `partial`, `unavailable`, `skipped`).
  - Zero-finding empty states briefly mention static scope but do not enumerate which engines ran, which engines were skipped/unavailable, or which perspective categories remain outside static scope.
- **Refinement Plan**:
  - Centralize coverage copy in `src/utils/coverageTerminology.ts` mapping statuses to unambiguous labels (`Full coverage within current V1 supported rules`, `Partial coverage — some categories not evaluated`, `Not tested — outside selected scan scope`, `Not tested`, `Analysis incomplete`) with explanatory tooltips everywhere.
  - On zero-finding scans (both Overview and Finding Registry), render an explicit scope breakdown showing files analyzed, engines executed, engines skipped/unavailable, and untested perspective categories — never implying zero findings equals complete security.

## 3. Unique Findings vs. Threat Perspective Mappings (`SecurityOverviewScreen.tsx`, `ClassificationDetailScreen.tsx`)
- **Observed (`before-overview-1364x636.png`)**:
  - Top bar displays `46 unique vulnerabilities`, while the 6 perspective chips display `24`, `42`, `38`, `12`, `16`, `15` (147 perspective associations total) with no visible explanation of why individual perspective counts exceed the unique total.
  - On `ClassificationDetailScreen`, the left summary reads `Associated 42` without referencing the unique scan total (`of 46 unique findings`).
- **Refinement Plan**:
  - Compute and verify exact counts via `computeFindingCountConsistency(scan)` directly from `scan.findings`.
  - Label overview header with both `Unique Findings` and `{N} perspective mappings across 6 lenses` (explaining that a single finding can map to multiple perspectives), and label chips with `{count} mapped`.
  - On Threat Detail, label `Mapped Findings` alongside `of {scan.findings.length} unique in scan`.

## 4. Threat Detail Readability (`ClassificationDetailScreen.tsx`)
- **Observed (`before-classification-1440x900.png`)**:
  - Body text (`def.summary`, subcategory descriptions, finding explanations) uses `12px` (`text-xs`), while metadata uses `11px` (`text-[11px]`).
  - Severity in finding rows renders as plain bracketed monospace (`[CRIT] Critical`) rather than high-contrast icon+label badges.
  - Filter inputs and sort selects use tight `py-1.5 text-xs` hit areas.
  - On scans with many triggered subcategories (e.g., 14/14 on `nova-commerce-fixture`), the full subcategory grid pushes `Mapped Findings` below the fold at `1440×900`.
- **Refinement Plan**:
  - Preserve the two-region layout (left 3D showcase + identity/coverage; right subcategories + mapped findings + search/filters).
  - Upgrade descriptions and body text to comfortable `13px–14px` (`text-[13px]`/`text-sm`, `leading-relaxed`) with stronger contrast (`#C5D1D7` / `#F1F5F5`).
  - Upgrade severity, confidence, and evidence indicators to distinct non-color-only badges, increase finding row padding and button/filter hit targets (`min-h-[36px]`), and add a clean compact/expand toggle when >6 subcategories are triggered so Mapped Findings are immediately reachable.

## 5. Finding Registry Usability & Scalability (`FindingRegistryScreen.tsx`)
- **Observed (`before-findings-1440x900.png`)**:
  - Finding cards do not show a brief vulnerability explanation preview before opening the finding detail view.
  - Large scans (46+ findings or hundreds of findings) render all rows simultaneously without pagination.
  - Search input lacks an inline clear button; severity summary card labels are small (`11px`).
- **Refinement Plan**:
  - Preserve all existing filters, sort, grouping, and back-navigation filter restoration.
  - Add 1–2 line vulnerability summary preview, prominent monospace `file:line` badge, clearer Confidence vs. Evidence distinction, inline search clear button, improved filter spacing, and client-side pagination (`25 / 50 / 100 / All` per page) that resets page index safely on filter change without losing filter state.

## 6. Overview Analytics Dock (`SecurityOverviewScreen.tsx`)
- **Observed (`before-overview-1364x636.png`)**:
  - At `1364×636`, the dock header wraps onto two lines, reducing vertical space for the 3D constellation.
  - Collapsed handle (`Expand Global Analytics`) does not communicate the specific analytics panels inside.
  - Expanded dock body has a fixed `max-h-[260px]` that can clip on very short viewports or underutilize taller screens.
- **Refinement Plan**:
  - Make collapsed state clearly signal available analytics (`Expand Analytics · Severity, Coverage, App Intel & Quality`) with proper `aria-expanded`.
  - Keep desktop dock header sleek on a single row (`flex-nowrap` on `lg+`) and size expanded body dynamically (`max-h-[min(360px,calc(100vh-14.5rem))] overflow-y-auto`) so every tab is comfortably readable and scrollable even at `1364×636` and `1280×720`.

## 7. Scan Transition Clarity (`src/App.tsx`, `src/components/ScanningOverlay.tsx`)
- **Observed**:
  - On scan completion, `completeScanWithTransition` waits `1100ms` while `ScanningOverlay` fades to `opacity-30`, making completion status (`completed` vs `partial`) hard to read right when the scan ends.
  - Completion heading always reads `Analysis complete` even when `status === 'partial'` or engines are unavailable.
- **Refinement Plan**:
  - Keep the 3D transition purposeful and brief (`650ms`, `0ms` under `prefers-reduced-motion: reduce`), with a non-blocking `Open Overview now` button and safety timeout guarantee.
  - Keep the overlay legible (`opacity-95` instead of `opacity-30`), report truthful terminal status (`Analysis complete`, `Completed with partial coverage`, `Scan cancelled`, `Analysis failed`), and provide `aria-live="polite"` status announcements.
