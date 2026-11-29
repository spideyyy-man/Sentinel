# Sentinel Phase 12 — Regression & Quality Verification Report

## 1. Automated Test Execution Summary

| Test Suite | Command | Tests | Passed | Failed | Duration |
|---|---|---|---|---|---|
| **Full Sentinel Core & Phase 1–11 Regression Suite** | `npm test` | 110 | **110** | **0** | 15.46s |
| **Phase 12 Filter Engine & Product Experience Suite** | `npx --yes tsx --test src/utils/findingFilters.test.ts evaluation/tests/phase12ProductExperience.test.ts` | 14 | **14** | **0** | 6.07s |
| **Live Browser E2E Suite (Playwright)** | `playwright-cli` against `http://localhost:3000` | 15 | **15** | **0** | Live run |
| **Live Browser Responsive Matrix (5 viewports × 5 screens)** | `playwright-cli` (`1440×900`, `1364×678`, `1280×720`, `768×1024`, `390×844`) | 25 | **25** | **0** | Live run |
| **Live Browser Accessibility Audit (5 screens)** | `playwright-cli` landmark/heading/skip-link/ARIA audit | 5 | **5** | **0** | Live run |

## 2. Regressions Caught & Fixed During Phase 12 Verification

1. **Router Backwards Compatibility (`server/engine/phase4.test.ts`)**:
   - *Symptom*: Adding `fromView?: 'findings' | 'overview'` caused `parseRoute('/scan/:id/finding/SNT-0001?from=business')` to include an explicit `fromView: undefined` own property, failing strict `deepStrictEqual` in Phase 4 router tests.
   - *Fix*: Updated `src/utils/router.ts` to attach `fromView` only when defined. Re-running `npm test` restored **110 / 110 PASS**.
2. **Finding Registry Backdrop Veil Layering (Caught via Screenshot Inspection)**:
   - *Symptom*: On initial browser capture, `FindingRegistryScreen` `<main>` lacked `relative z-10`, causing the fixed `z-[5]` atmospheric veil to dim the upper viewport.
   - *Fix*: Added `relative z-10` and aligned top padding (`pt-6`) on `FindingRegistryScreen`'s `<main>`. Re-verified via fresh full-page screenshots (`05-findings-registry`, `09-secure-empty-state`, `390px` mobile).
3. **Skip-to-Content Link Full-Page Visibility (Caught via Screenshot Inspection)**:
   - *Symptom*: `.sentinel-skip-link` used `top: -100px` without clipping/opacity hiding, causing it to appear mid-page during full-page scrolling captures.
   - *Fix*: Updated `.sentinel-skip-link` in `src/index.css` to standard accessible visual hiding (`1px×1px`, `clip: rect(0,0,0,0)`, `opacity: 0`, `pointer-events: none`) revealed strictly on `:focus` / `:focus-visible`. Re-verified both visually and programmatically (`skipHiddenWhenUnfocused: true`).
4. **Home Hero Initial Paint Truncation & Mobile Contrast (Caught via Screenshot Inspection)**:
   - *Symptom*: Delayed typewriter animation left `"You build. We find what"` incomplete on first paint, and 3D geometry slightly reduced mobile subtitle contrast at `390×844`.
   - *Fix*: Rendered the complete headline (`"You build. We find what could break."`) immediately on mount and added a subtle mobile-only dark scrim behind the hero text block (`lg:bg-transparent`).

## 3. Detection Engine & Sample Control Integrity
Verified in `evaluation/tests/phase12ProductExperience.test.ts` and live browser runs:
- **Vulnerable Express API (`js-vulnerable-express-api`)**: 6 unique findings detected (OS Command Injection, SQL Injection, Cross-File BOLA/IDOR, Overly Broad Express Proxy Trust, Missing Express Security Header Middleware, Missing Lockfile).
- **Secure Express API (`js-secure-express-api`)**: 0 findings (honest static-scope empty state confirmed).
- **Vulnerable Flask API (`py-vulnerable-flask-api`)**: Python findings detected cleanly across cross-file SQLi, CMDi, IDOR, Jinja2 XSS, XXE, and config rules.
- **Secure Flask API (`py-secure-flask-api`)**: 0 findings.
- **Mixed JS/TS + Python Language Scoping**: `auto` analyzes both; `javascript_typescript` excludes Python with explicit exclusion count; `python` excludes JS/TS with explicit exclusion count.
- **Approval-Gated Remediation Verification**: Confirmed end-to-end in browser on `SNT-0005` (`Overly Broad Express Proxy Trust`) — rescan completed in `387ms`, reducing findings `6 → 5`, returning `VERIFIED FIXED` with 4/4 regression guards passing (`Patched File Syntax & Parser Integrity Guard`, `Static Analysis Coverage Preservation Guard`, `Positive Control — Target Finding Resolution`, `Negative Control — No New Security Regressions`).

## 4. Performance Observations
From `evaluation/results/phase-12/phase-12-performance-results.json`:
- **Route transitions**: Overview → Finding Registry `96ms`; Finding Registry → Finding Detail `94ms`.
- **DOM complexity**: Light and flat across all screens (`home: 276`, `overview: 216`, `findings: 413`, `finding: 275`, `classification: 341` DOM nodes).
- **WebGL lifecycle**: Properly suspended (`data-webgl-paused="true"`) on `findings` and `finding` screens; active (`"false"`) on `home`, `overview`, and `classification`.
- **Sample scan end-to-end durations (including UI transition)**: Vulnerable Express `2.57s`, Secure Express `4.78s`, Vulnerable Flask `5.26s`.

## 5. Build & Static Typecheck Gate
- TypeScript + Vite production build (`compile_applet`) and linter (`lint_applet`) verified clean with 0 errors.
