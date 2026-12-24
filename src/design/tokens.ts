/**
 * Sentinel Phase 12 — Central Visual Design Token System
 * Direction: ink blue surfaces, periwinkle actions; colour otherwise means evidence.
 */

export const SENTINEL_COLORS = {
  surface: {
    bg: '#0B0E17',
    base: '#121726',
    elevated: '#1A2133',
    raised: '#252E44',
    border: '#2C3650',
    borderSubtle: 'rgba(44, 54, 80, 0.55)',
    code: '#070A11',
  },
  text: {
    primary: '#EEF1F8',
    secondary: '#B4BDD0',
    muted: '#8792AB',
    disabled: '#64747D',
  },
  accent: {
    // Actions and selection. Mint is reserved for verified success.
    action: '#9DB0FF',
    actionHover: '#BCC9FF',
    actionSoft: '#1E2750',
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
    unknown: '#8792AB',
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

export const SENTINEL_TYPE = { meta: '11px', body: '14px', title: '18px', display: '36px' } as const;
export const SENTINEL_SPACE = { xs: '4px', sm: '8px', md: '16px', lg: '24px', xl: '32px' } as const;
