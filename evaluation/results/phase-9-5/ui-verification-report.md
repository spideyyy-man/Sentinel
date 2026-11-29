# Sentinel Phase 9.5 — Live UI Verification Report

## Scope & Environment

- **Target URL**: `http://localhost:3000` (Express + Vite dev server, production-equivalent React UI + live `/api/samples` and `/api/scan/sample` endpoints).
- **Browser Automation**: Headless Chromium via `playwright-cli`.
- **Viewports Tested**:
  - Desktop: `1440×900`
  - Tablet: `768×1024`
  - Mobile: `390×844`

---

## 1. Entrance Screen Layout & Overflow Verification

| Viewport | `innerWidth` | `scrollWidth` | Horizontal Overflow | Result |
| --- | --- | --- | --- | --- |
| Desktop (`1440×900`) | 1440 | 1440 | `false` | PASS |
| Tablet (`768×1024`) | 768 | 768 | `false` | PASS |
| Mobile (`390×844`) | 390 | 390 | `false` | PASS |

### Verified Entrance Elements
- Existing `Project Source` tabs (`ZIP Archive`, `Local Folder`, `GitHub Repo`), drag-and-drop upload area, `Scan Scope` selector, `Analyse my project`, `Scan test fixture`, and the 3D application architecture model remain intact and functional.
- Compact `PROJECT LANGUAGE` selector renders with 3 radio options (`Auto-detect` checked by default, `JavaScript / TypeScript`, `Python`) and the exact required helper text:
  > *"Know your project's language? Selecting it can speed up scanning by skipping unnecessary language detection. Choose Auto-detect for mixed-language projects."*
- `TRY SENTINEL WITH SAMPLE PROJECTS` section renders below the hero intake grid with the exact subtitle:
  > *"Explore what Sentinel detects before scanning your own application."*
- All 4 built-in sample cards render from live `GET /api/samples`:
  1. `Express API` (`Intentionally Vulnerable`, crimson badge, primary CTA)
  2. `Express Secure API` (`Secure Reference`, emerald badge, subtle secondary CTA)
  3. `Flask API` (`Intentionally Vulnerable`, crimson badge, primary CTA)
  4. `Flask Secure API` (`Secure Reference`, emerald badge, subtle secondary CTA)

---

## 2. Visual Critique & Targeted Polish Applied

During Round 1 inspection at `390×844`, two narrow-viewport spacing issues were identified and resolved before Round 2 re-verification:
1. **`TopBar.tsx` right-hand label clipping**: On `390px` width, `V1 · Evidence-Based Static Engine` touched the right edge. Updated to display compact `V1 · Static Engine` below the `sm` breakpoint while preserving `V1 · Evidence-Based Static Engine` on `sm+` viewports.
2. **`HomeIntakeScreen.tsx` `Scan Scope` header row**: Added `flex-wrap gap-x-2 gap-y-0.5` so the label and green helper note wrap cleanly on `390px` viewports instead of colliding horizontally.

Round 2 verification on `390×844` confirmed clean wrapping, full legibility, and `scrollWidth === 390` (`hasHorizontalOverflow: false`).

---

## 3. Interactive User Journeys Verified

### Journey A — Read-Only Code Preview Modal (`View project`)
1. Clicked `View project` on `Express API` (`js-vulnerable-express-api`) at `1440×900`.
2. Verified `[data-testid="sample-code-preview-modal"]` opened cleanly over a dimmed backdrop with file count (`7 files`), size (`3.7 KB`), and `Read-only preview` indicator.
3. Clicked `src/services/exportService.js` in the file tree sidebar; verified the code viewer switched immediately and rendered all 17 lines (`exec(` visible inside safe JSX text nodes, no raw HTML injection).
4. Pressed `Escape`; verified the modal detached cleanly from the DOM.

### Journey B — One-Click Sample Scan with Explicit Language Selection (`Python` → `Flask API`)
1. Selected `Python` in the `PROJECT LANGUAGE` radio group (`aria-checked="true"`).
2. Clicked `Scan this sample` on `Flask API` (`py-vulnerable-flask-api`), triggering live `POST /api/scan/sample` on the server (bypassing browser upload).
3. Verified automatic navigation to `/scan/:id/overview` (`[data-sentinel-screen="overview"]`) displaying `4 unique vulnerabilities · 7 files analyzed` (`2 Critical`, `2 High`).
4. Expanded the `Coverage & Engines` dock tab and verified `[data-testid="language-selection-summary"]` displayed:
   - `Mode: Python · Confidence: high`
   - `Explicit Python mode selected (5 Python source file(s) assigned; JS/TS adapter skipped).`
   - `Active adapters: python-adapter (5 files)`
   - `Skipped: js-ts-adapter`

### Journey C — Negative Control Sample Scan with Auto-Detect (`Auto-detect` → `Express Secure API`)
1. Clicked `Scan this sample` on `Express Secure API` (`js-secure-express-api`) under default `Auto-detect` mode.
2. Verified automatic navigation to `/scan/:id/overview`.
3. Expanded `Coverage & Engines` and verified `[data-testid="language-selection-summary"]` displayed:
   - `Mode: Auto-detect · Confidence: high`
   - `Auto-detected JavaScript / TypeScript (5 source file(s), 2 manifest(s)); skipped Python AST analysis.`
   - `Active adapters: js-ts-adapter (5 files)`
   - `Skipped: python-adapter`

---

## 4. Browser Console & Runtime Health

- **Console Errors**: `0` across Round 1 and Round 2 sessions.
- **Console Warnings**: `0` across Round 1 and Round 2 sessions.
- **Failed Network Requests**: None observed during sample listing, code preview loading, or end-to-end sample scan flows.
