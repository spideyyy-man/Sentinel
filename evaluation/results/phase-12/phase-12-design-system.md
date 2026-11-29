# Sentinel Phase 12 — Visual Design System Specification

## 1. Visual Direction
**Graphite + Deep Blue-Black + Mint + Restrained Semantic Accents**

Sentinel is a dark-first application security workspace built around clear surface elevation, restrained typography, and unambiguous semantic signalling. Surfaces rely on disciplined tonal layering and crisp `#30404B` boundaries rather than heavy glass blur or decorative gradients.

## 2. Central Token Architecture
All tokens are centrally defined and synchronized across:
- `src/design/tokens.ts` (`SENTINEL_COLORS`, `SENTINEL_MOTION`, `SENTINEL_RADII`)
- `src/index.css` (`--sn-*` CSS custom properties and Tailwind `@theme` `--color-sn-*` variables)
- `shared/taxonomy.ts` (`SEVERITY_META`, `VERIFICATION_STATUS_META`)
- `src/three/sceneLifecycle.ts` (`PHASE3_COLORS` 3D hex palette)
- `shared/reportBuilder.ts` (exported standalone HTML report stylesheet)

Automated consistency is enforced by `evaluation/tests/phase12ProductExperience.test.ts`.

## 3. Colour Tokens

### Base Surfaces
| Token | CSS Variable | Hex | Role |
|---|---|---|---|
| Background | `--sn-bg` | `#0B1117` | Main application canvas and recessed code wells |
| Surface | `--sn-surface` | `#111B23` | Primary sections, cards, and data panels |
| Elevated | `--sn-elevated` | `#192630` | Interactive controls, modals, and secondary panels |
| Raised | `--sn-raised` | `#22323D` | Hover, active, and focused container states |
| Border | `--sn-border` | `#30404B` | Structural dividers and panel boundaries |

### Typography Colours
| Token | CSS Variable | Hex | Role |
|---|---|---|---|
| Primary text | `--sn-text-primary` | `#F1F5F5` | Headings, finding titles, primary values |
| Secondary text | `--sn-text-secondary` | `#B3C0C6` | Body copy, technical descriptions, metadata |
| Muted text | `--sn-text-muted` | `#82939C` | Labels, timestamps, non-critical captions |
| Disabled text | `--sn-text-disabled` | `#64747D` | Disabled inputs and unavailable placeholders |

### Primary & Optional Accents
| Token | CSS Variable | Hex | Role |
|---|---|---|---|
| Primary mint | `--sn-mint` | `#75DDB1` | Primary CTAs, active navigation, positive outcomes, confirmed remediations |
| Hover mint | `--sn-mint-hover` | `#97EAC6` | Hover state for primary mint actions |
| Soft mint surface | `--sn-mint-soft` | `#18382E` | Active tab fill, verified fixed badge surface |
| AI violet (restricted) | `--sn-ai-violet` | `#A99CEB` | Used **exclusively** for the optional Gemini AI walkthrough panel & action on Finding Detail |

### Security Severity Colours
| Severity | Hex | Non-Colour Marker & Icon |
|---|---|---|
| Critical | `#F07178` | `CRIT` + `ShieldAlert` |
| High | `#E99A68` | `HIGH` + `AlertTriangle` |
| Medium | `#E5C36D` | `MED` + `AlertCircle` |
| Low | `#83B8E5` | `LOW` + `Info` |
| Informational | `#A5B3BB` | `INFO` + `Info` |

### System Status Colours
| Status | Hex | Semantics |
|---|---|---|
| Success / Verified Fixed | `#75DDB1` | Confirmed resolution or full engine execution |
| Warning / Partial / Needs Review | `#E5C36D` | Partial coverage, absent-in-app-code headers, awaiting approval |
| Error / Failed / Still Present | `#F07178` | Validation failure, scan failure, unresolved vulnerability |
| Processing / In Progress | `#88BCE8` | Active scan stages, running verification rescan |
| Unknown / Not Tested / Cancelled | `#82939C` | Static limitations, skipped engines, user-cancelled scans |

### Semantic Honesty Guardrails
1. **Severity ≠ Confidence**: Displayed as separate badges on every Finding Registry row, Perspective Detail card, and Finding Detail header.
2. **Never Colour Alone**: Every severity and remediation status combines an explicit text label and semantic icon.
3. **Honest Partial Coverage**: Partial or not-tested coverage uses amber (`#E5C36D`) or muted (`#82939C`)—never mint success styling.

## 4. Typography System
Loaded via `index.html` and mapped in `src/index.css`:
- **Display / Headings**: `Space Grotesk` (`--font-display`)
- **UI / Body**: `Inter` (`--font-sans`)
- **Code / Technical Metadata**: `IBM Plex Mono` (`--font-mono`, paired with `tabular-nums` for counts, line numbers, and timers)

Minimum readable metadata floor across upgraded screens is `11px`–`12px` (`text-[11px]`/`text-xs`) with high-contrast `#B3C0C6` / `#F1F5F5` ink on graphite surfaces.

## 5. Motion & Accessibility
- Micro-interactions: `150ms`, panel reveals: `200ms–220ms`, screen enters: `260ms–300ms` using `cubic-bezier(0.16, 1, 0.3, 1)`.
- Zero GSAP usage; pure CSS + Three.js requestAnimationFrame loop.
- Full `prefers-reduced-motion: reduce` support disables animations and skips cinematic transitions.
- Global `:focus-visible` `2px solid #75DDB1` focus outlines and a keyboard-only `.sentinel-skip-link` targeting `#sentinel-main`.
