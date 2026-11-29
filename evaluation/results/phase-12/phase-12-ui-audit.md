# Sentinel Phase 12 — Full Product UX & Functional Audit

**Audit Date:** 2026-11-29  
**Baseline Scope:** Complete frontend (`src/`), shared taxonomy/report builders (`shared/`), and scan session orchestration (`server.ts`, `server/engine/scanOrchestrator.ts`).  
**Reference Context:** Existing Sentinel application (Phases 1–11) and November 29 screen recording (~1364 × 678 desktop reference).

---

## 1. Executive Summary

Sentinel has a strong, distinctive engineering foundation: deterministic JS/TS and Python static engines, six procedural 3D threat perspectives, real sample scanning, and an approval-gated remediation verification loop. However, auditing all 21 screens and workflows revealed **high-impact visual consistency, discoverability, workflow completeness, and responsive ergonomics gaps**:

1. **Fragmented Colour & Surface System (P0):** Over 150 scattered hardcoded hex values (`#0B1015`, `#111920`, `#19242C`, `#69DDA5`, `#EF7777`, `#E6B96B`, `#AAB6BC`, `#9FB0BA`) across 10+ components and `shared/taxonomy.ts`. High (`#E6B96B`) and Medium (`#D4A559`) severities are nearly indistinguishable warm yellows, and AI features share the exact same mint accent as primary deterministic actions.
2. **Missing Global Finding Registry (P0):** Users can only inspect findings one threat perspective at a time (`ClassificationDetailScreen`) or top-5 in the collapsed analytics dock. There is no unified **Finding Registry** screen supporting multi-axis filtering (severity, confidence, language, framework, perspective, status), sorting, grouping, and filter-state persistence across navigation.
3. **Scanning Workflow Lacks Cancellation & Live Telemetry (P0):** `ScanningOverlay` renders static stage strings without real-time file counters (`discovered / analyzed / skipped`), detected languages, active engines, elapsed timer, or a working **Cancel Scan** control wired into the backend orchestrator (`AbortSignal`).
4. **Intake Flow Hierarchy & Validation Ergonomics (P1):** On `HomeIntakeScreen`, `Scan Scope` sits between `Project Source` and `Project Language`, separating source selection from language configuration. Validation errors appear at the bottom of the form rather than adjacent to the active input surface.
5. **Typography & Readability Density (P1):** Multiple metadata labels drop to `10px` (`text-[10px]`) in muted `#AAB6BC/70`, reducing legibility on `1364 × 678` and `1280 × 720` laptop displays. The typography stack drifted from the intended `Space Grotesk` + `Inter` + `IBM Plex Mono` system.
6. **Analytics & Threat Detail Gaps (P1):** Global Analytics shows severity bars and top-5 findings, but lacks a real **Vulnerability Category distribution** visualization. `ClassificationDetailScreen` lacks finding sorting and clear-all-filters controls.
7. **Remediation Lifecycle Visual Clarity (P1):** `FindingDetailScreen` implements the 4-step workflow but combines multiple lifecycle states into generic bordered boxes rather than clear semantic status tokens (`Not Started`, `Awaiting Approval`, `Applying & Verifying`, `Verified Fixed`, `Still Present`, `Partially Fixed`, `Verification Incomplete`, `New Regression Detected`) with explicit icons + labels.
8. **Responsive & Touch Viewport Gaps (P2):** At `1364 × 678` (reference recording viewport) and `1280 × 720`, the Hero + Intake section and Overview 3D cluster margins are tight vertically; on mobile (`390 × 844`), TopBar action buttons, filter bars, and finding detail tables need tighter wrapping protection and explicit skip-navigation / touch-target sizing.

---

## 2. Screen-by-Screen & Workflow Audit (All 21 Areas)

| # | Screen / Workflow | Current State | Concrete Issues Found | Priority |
|---|---|---|---|---|
| 1 | **Entrance / Project Intake** | Split hero + intake panel + 3D architectural model | Scattered surface colors; `Scan Scope` splits `Project Source` and `Project Language`; validation errors sit far below inputs; lacks explicit per-state feedback (empty / selected / validating / uploading / error). | **P0** |
| 2 | **Sample Project Library** | 2×2 grid of Express & Flask vulnerable/secure samples | Uses legacy hex palette (`#69DDA5`/`#EF7777`); missing explicit framework/control visual consistency with graphite elevated tokens. | **P1** |
| 3 | **Sample Source Preview** | Modal with file tree + read-only code table | Uses bordered pill tag for vulnerable/secure type, legacy `#080C10`/`#AAB6BC` colors, and `10px` uppercase sidebar header. | **P1** |
| 4 | **ZIP Upload** | Drag-and-drop + browse input | File limits (`25 MB`) visible, but error banner renders far below scope/language controls instead of next to the dropzone. | **P1** |
| 5 | **Local Folder Import** | Native directory picker + fallback input + drag-drop | Progress text and skipped-file summary are small; error state detached from dropzone. | **P1** |
| 6 | **GitHub Import** | Public repo URL input + server fetch | Validation message appears below scope/language rather than immediately beneath the URL field. | **P1** |
| 7 | **Language Selection** | Auto-detect, JS/TS, Python radio group | Placed below Scan Scope instead of directly adjacent to Project Source. | **P1** |
| 8 | **Scan Scope Selection** | Frontend, Backend, Full Stack radio group | Good clarity; align active borders and muted copy to central `#75DDB1` / `#18382E` / `#B3C0C6` tokens. | **P2** |
| 9 | **Scanning Progress** | Linear stage checklist in `ScanningOverlay` | **No cancellation button or backend abort support**; no elapsed timer; no live files discovered/analyzed/skipped counters; no detected language or active engine readout; no explicit indeterminate progress indicator. | **P0** |
| 10 | **Security Overview** | 3D 6-perspective canvas + Top Executive Bar + Bottom Dock | No direct jump to full **Finding Registry**; hardcoded legacy colors; `10px` micro-text on perspective chips; vertical tightness at `1364 × 678`. | **P0** |
| 11 | **Six Threat Perspectives** | Procedural 3D sculptures + projected HTML chips + hover card | 3D `PHASE3_COLORS` (`#0B1015`, `#34D399`, `#D94854`, `#D99B38`) diverge slightly from Phase 12 semantic tokens (`#0B1117`, `#75DDB1`, `#F07178`, `#E99A68`, `#E5C36D`). | **P1** |
| 12 | **Threat-Specific Detail Pages** | Left 3D showcase + summary; right subcategories + findings | Missing **Sort** control; `10px` motif/reset labels; no quick jump to full Finding Registry; `1364 × 678` left column slightly tall. | **P1** |
| 13 | **Finding Registry** | **Missing as dedicated full-featured view** | Only top-5 priority findings appear in collapsed Overview dock. No cross-perspective search, confidence/language/framework/perspective/status filters, sorting, or grouping. | **P0** |
| 14 | **Finding Details** | Full-width reading column with metadata, evidence, explanations, remediation | Needs clearer 5-section visual hierarchy (`Summary`, `Evidence`, `Security Context`, `Remediation`, `Verification`), readable `12px+` metadata, and distinct `#A99CEB` violet accent for AI-assisted Gemini walkthrough. | **P1** |
| 15 | **Source-to-Sink Traces** | Ordered list of source/propagator/sink snippets | Uses legacy colors and uppercase role text; can be visually clearer with connector flow badges (icon + label) and consistent token colors. | **P2** |
| 16 | **Remediation Recommendations** | Deterministic guidance + secure pattern + optional AI steps | Good engineering content; align containers to `#111B23`/`#192630` graphite surfaces with `#30404B` borders instead of nested glass boxes. | **P2** |
| 17 | **Patch Preview & Approval** | Unified diff + checkbox + Approve/Reject buttons | Needs explicit status pill-free state header (`Not Started`, `Awaiting Approval`, `Rejected`, `Applying & Verifying`) and clear visual distinction between diff additions (`#75DDB1`) and removals (`#F07178`). | **P1** |
| 18 | **Remediation Verification** | Rescan status banner + regression check grid | Align every verification status (`Verified Fixed`, `Finding Still Present`, `Partially Fixed`, `New Security Issue Introduced`, `Verification Incomplete`, `Unable to Verify`) with icons + Phase 12 semantic colours. | **P1** |
| 19 | **Analytics** | Collapsible 4-tab dock (`Severity & Priority`, `Coverage & Engines`, `Application Intel`, `Code Quality`) | Missing **Vulnerability Category Distribution** chart; dock body `max-h-[220px]` feels cramped on tall screens; smooth height/opacity transition needed. | **P1** |
| 20 | **Export Workflows** | JSON & HTML download buttons in TopBar and Dock | Works reliably; ensure HTML report builder (`shared/reportBuilder.ts`) inherits updated Phase 12 severity & surface tokens too! | **P2** |
| 21 | **Scan History & Navigation** | Recent scans panel on Home + browser history deep links | Add Finding Registry route (`/scan/:scanId/findings`), preserve registry filter state during Finding Detail back/forward navigation, and show cancelled/partial status clearly in saved scan history. | **P1** |

---

## 3. Prioritised Implementation Plan

1. **P0 — Central Design Token Architecture**: Create `src/design/tokens.ts`, update `index.html` (`Space Grotesk` + `Inter` + `IBM Plex Mono`), update `src/index.css` CSS custom properties & surface utilities, update `shared/taxonomy.ts` and `shared/reportBuilder.ts` severity/status hexes, and synchronize `src/three/sceneLifecycle.ts` & `threatMaterials.ts`.
2. **P0 — Real Scan Cancellation & Live Telemetry**: Extend `shared/types.ts`, `server/engine/scanOrchestrator.ts`, and `server.ts` with `POST /api/scan/:scanId/cancel`, `AbortSignal` propagation, `'cancelled'` scan status, and live telemetry (`filesDiscovered`, `filesAnalyzed`, `filesSkipped`, `detectedLanguages`, `activeEngines`, `startedAtMs`, `warnings`). Upgrade `ScanningOverlay.tsx` accordingly.
3. **P0 — Dedicated Finding Registry (`/scan/:scanId/findings`)**: Build pure, unit-tested `src/utils/findingFilters.ts` (search, multi-facet filters, sorting, grouping) + `src/components/FindingRegistryScreen.tsx`, integrate into `src/utils/router.ts`, `src/App.tsx`, `TopBar.tsx`, and `SecurityOverviewScreen.tsx` with preserved filter state.
4. **P1 — Screen Refinements**: Refine `HomeIntakeScreen` (Project Source → Language → Scope hierarchy, adjacent inline validation, explicit source status states), `SampleProjectLibrary` & `SampleCodePreviewModal`, `SecurityOverviewScreen` (category distribution chart, readable contrast, direct Registry access), `ClassificationDetailScreen` (sorting, clearer density), and `FindingDetailScreen` (5-section hierarchy, violet `#A99CEB` AI accent, explicit remediation lifecycle states).
5. **P2 — Responsive, Accessibility & Verification**: Add skip-to-content link, keyboard/ARIA checks, verify all 5 viewports (`1440×900`, `1364×678`, `1280×720`, `768×1024`, `390×844`), run full unit + E2E + performance + accessibility verification, and generate all Phase 12 deliverables under `evaluation/results/phase-12/`.
