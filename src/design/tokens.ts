/**
 * Sentinel Phase 12 — Central Visual Design Token System
 * Direction: Graphite + Deep Blue-Black + Mint + Restrained Semantic Accents
 */

export const SENTINEL_COLORS = {
  surface: {
    bg: '#0B1117',
    base: '#111B23',
    elevated: '#192630',
    raised: '#22323D',
    border: '#30404B',
    borderSubtle: 'rgba(48, 64, 75, 0.55)',
    code: '#080D12',
  },
  text: {
    primary: '#F1F5F5',
    secondary: '#B3C0C6',
    muted: '#82939C',
    disabled: '#64747D',
  },
  accent: {
    mint: '#75DDB1',
    mintHover: '#97EAC6',
    mintSoft: '#18382E',
    violet: '#A99CEB',
    violetSoft: 'rgba(169, 156, 235, 0.14)',
    violetBorder: 'rgba(169, 156, 235, 0.36)',
  },
  severity: {
    Critical: '#F07178',
    High: '#E99A68',
    Medium: '#E5C36D',
    Low: '#83B8E5',
    Informational: '#A5B3BB',
  },
  status: {
    success: '#75DDB1',
    warning: '#E5C36D',
    error: '#F07178',
    processing: '#88BCE8',
    unknown: '#82939C',
  },
} as const;

export const SENTINEL_MOTION = {
  microMs: 150,
  panelMs: 220,
  pageMs: 300,
  easing: 'cubic-bezier(0.16, 1, 0.3, 1)',
} as const;

export const SENTINEL_RADII = {
  control: '8px',
  panel: '12px',
  surface: '16px',
} as const;
