import type { PerspectiveSummary, ThreatPerspectiveId } from '../../shared/types';
import type { ActiveScreen } from '../components/TopBar';

export interface ProjectedThreatAnchor {
  id: ThreatPerspectiveId;
  x: number;
  y: number;
  visible: boolean;
}

export interface ShowcaseRect {
  left: number;
  top: number;
  width: number;
  height: number;
}

export interface ThreatVisualState {
  status: 'critical' | 'high' | 'medium' | 'low' | 'calm' | 'partial_empty';
  accentHex: number;
  secondaryHex: number;
  intensity: number;
  activeMarkerCount: number;
  isCalm: boolean;
  isPartialCoverage: boolean;
  markerSeverities: ('Critical' | 'High' | 'Medium' | 'Low')[];
  activeSubcategoryCount: number;
}

export interface DisposalReport {
  geometriesDisposed: number;
  materialsDisposed: number;
  texturesDisposed: number;
  skippedSharedMaterials: number;
}

export interface OverviewNodeLayout {
  pos: [number, number, number];
  scale: number;
  tier: 'primary' | 'secondary';
  labelYOffset: number;
}

export interface ContextualPanelBox {
  left: number;
  top: number;
  placement: 'right' | 'left' | 'above' | 'below';
}

export const PHASE3_COLORS = {
  bg: 0x0b1117,
  metalDark: 0x192630,
  metalMid: 0x22323d,
  metalLight: 0x3b4f5e,
  glassTint: 0x8fb4c8,
  mint: 0x75ddb1,
  emerald: 0x5bc69a,
  red: 0xf07178,
  amber: 0xe99a68,
  blue: 0x83b8e5,
  muted: 0x82939c,
} as const;

export const MAX_FINDING_MARKERS_PER_SCENE = 12;

/**
 * Pure pause/resume policy for the single shared WebGL renderer.
 * Suspends rendering whenever Screen 04 (Finding Detail) is active or the browser tab is hidden.
 */
export function shouldSuspendWebGL(screen: ActiveScreen, documentHidden: boolean): boolean {
  return documentHidden || screen === 'finding' || screen === 'findings';
}

/**
 * Epsilon-gated projection comparison to eliminate idle React re-render storms.
 * Returns true only when anchor list membership, visibility, or screen positions changed beyond epsilonPx.
 */
export function shouldEmitAnchors(
  prev: ProjectedThreatAnchor[],
  next: ProjectedThreatAnchor[],
  epsilonPx = 1.5,
): boolean {
  if (prev.length !== next.length) return true;
  for (let i = 0; i < next.length; i++) {
    const a = prev[i];
    const b = next[i];
    if (a.id !== b.id || a.visible !== b.visible) return true;
    if (!b.visible) continue;
    if (Math.hypot(a.x - b.x, a.y - b.y) > epsilonPx) return true;
  }
  return false;
}

/**
 * Computes deterministic, data-driven visual parameters for a 3D threat environment from real scan data.
 * Never fabricates vulnerability markers when uniqueFindingCount is 0.
 */
export function computeThreatVisualState(summary?: PerspectiveSummary): ThreatVisualState {
  if (!summary) {
    return {
      status: 'calm',
      accentHex: PHASE3_COLORS.mint,
      secondaryHex: PHASE3_COLORS.blue,
      intensity: 0.12,
      activeMarkerCount: 0,
      isCalm: true,
      isPartialCoverage: false,
      markerSeverities: [],
      activeSubcategoryCount: 0,
    };
  }

  const isPartialCoverage =
    summary.coverageStatus === 'Partial (V1 Scope)' ||
    summary.coverageStatus === 'Not Tested' ||
    summary.coverageStatus === 'Skipped for Mode';

  const total = summary.uniqueFindingCount;
  const crit = summary.severityCounts.Critical || 0;
  const high = summary.severityCounts.High || 0;
  const med = summary.severityCounts.Medium || 0;
  const low = (summary.severityCounts.Low || 0) + (summary.severityCounts.Informational || 0);

  const activeSubcategoryCount = Object.values(summary.subcategoryCounts || {}).filter((n) => n > 0).length;

  if (total === 0) {
    return {
      status: isPartialCoverage ? 'partial_empty' : 'calm',
      accentHex: PHASE3_COLORS.mint,
      secondaryHex: isPartialCoverage ? PHASE3_COLORS.amber : PHASE3_COLORS.blue,
      intensity: 0.14,
      activeMarkerCount: 0,
      isCalm: true,
      isPartialCoverage,
      markerSeverities: [],
      activeSubcategoryCount: 0,
    };
  }

  let status: ThreatVisualState['status'] = 'low';
  let accentHex: number = PHASE3_COLORS.blue;
  if (crit > 0) {
    status = 'critical';
    accentHex = PHASE3_COLORS.red;
  } else if (high > 0) {
    status = 'high';
    accentHex = PHASE3_COLORS.amber;
  } else if (med > 0) {
    status = 'medium';
    accentHex = PHASE3_COLORS.amber;
  }

  const weightedScore = crit * 1.0 + high * 0.65 + med * 0.35 + low * 0.15;
  const intensity = Math.min(1, Math.max(0.24, weightedScore / 4.2));
  const activeMarkerCount = Math.min(MAX_FINDING_MARKERS_PER_SCENE, total);

  // Distribute real finding severities proportionally across capped markers
  const markerSeverities: ThreatVisualState['markerSeverities'] = [];
  const rawList: ('Critical' | 'High' | 'Medium' | 'Low')[] = [
    ...Array<'Critical'>(crit).fill('Critical'),
    ...Array<'High'>(high).fill('High'),
    ...Array<'Medium'>(med).fill('Medium'),
    ...Array<'Low'>(low).fill('Low'),
  ];

  if (rawList.length <= activeMarkerCount) {
    markerSeverities.push(...rawList);
  } else {
    for (let i = 0; i < activeMarkerCount; i++) {
      const idx = Math.min(rawList.length - 1, Math.floor((i * rawList.length) / activeMarkerCount));
      markerSeverities.push(rawList[idx]);
    }
  }

  return {
    status,
    accentHex,
    secondaryHex: isPartialCoverage ? PHASE3_COLORS.amber : PHASE3_COLORS.blue,
    intensity,
    activeMarkerCount,
    isCalm: false,
    isPartialCoverage,
    markerSeverities,
    activeSubcategoryCount,
  };
}

/**
 * Computes responsive 3D spatial layout for the 6 threat environments on the Security Overview screen.
 * Places 3 environments in the Left Wing and 3 in the Right Wing around a clear central telemetry corridor
 * so Top-Centre metrics and Bottom-Centre analytics never collide with 3D structures.
 */
export function computeOverviewLayout3D(aspect: number): Record<ThreatPerspectiveId, OverviewNodeLayout> {
  const safeAspect = Number.isFinite(aspect) && aspect > 0.5 ? aspect : 1.6;
  const xSpread = Math.min(1.04, Math.max(0.76, safeAspect / 1.62));

  return {
    // Primary perspectives: larger, foreground prominence — framed cleanly inside viewport edges
    user: {
      pos: [-4.78 * xSpread, 1.56, 0.25],
      scale: 0.85,
      tier: 'primary',
      labelYOffset: 1.18,
    },
    hacker: {
      pos: [-2.05 * xSpread, -0.06, 0.55],
      scale: 0.92,
      tier: 'primary',
      labelYOffset: 1.24,
    },
    business: {
      pos: [4.78 * xSpread, 1.56, 0.25],
      scale: 0.85,
      tier: 'primary',
      labelYOffset: 1.18,
    },
    // Secondary perspectives: compact, balanced lower/outer wings
    infrastructure: {
      pos: [-4.82 * xSpread, -1.64, -0.18],
      scale: 0.65,
      tier: 'secondary',
      labelYOffset: 0.94,
    },
    data: {
      pos: [2.05 * xSpread, -0.06, 0.34],
      scale: 0.72,
      tier: 'secondary',
      labelYOffset: 1.0,
    },
    supply_chain: {
      pos: [4.82 * xSpread, -1.64, -0.18],
      scale: 0.65,
      tier: 'secondary',
      labelYOffset: 0.94,
    },
  };
}

/**
 * Computes a viewport-clamped position for the contextual hover card anchored near a 3D threat environment.
 * Places outer-wing hovers inward into the central corridor and inner-wing hovers cleanly in the open
 * upper/lower central band so sibling 3D sculptures are never obscured.
 */
export function clampContextualPanelPosition(
  anchor: { x: number; y: number },
  panelSize: { width: number; height: number },
  viewport: { width: number; height: number },
  safeInsets: { top: number; bottom: number; horizontal: number } = {
    top: 152,
    bottom: 96,
    horizontal: 18,
  },
): ContextualPanelBox {
  const isNearCenterX = Math.abs(anchor.x - viewport.width * 0.5) < viewport.width * 0.22;
  const maxTop = Math.max(
    safeInsets.top,
    viewport.height - panelSize.height - safeInsets.bottom,
  );

  if (isNearCenterX) {
    // Place cleanly in the open upper-center corridor beneath the Top-Centre bar so sibling inner sculpture stays completely clear
    const centeredLeft = Math.round(
      Math.max(
        safeInsets.horizontal,
        Math.min(viewport.width - panelSize.width - safeInsets.horizontal, (viewport.width - panelSize.width) * 0.5),
      ),
    );
    const upperTop = Math.round(Math.max(safeInsets.top + 4, Math.min(maxTop, safeInsets.top + 8)));
    return {
      left: centeredLeft,
      top: upperTop,
      placement: anchor.x < viewport.width * 0.5 ? 'right' : 'left',
    };
  }

  const gap = 128;
  const isLeftHalf = anchor.x < viewport.width * 0.5;
  let placement: ContextualPanelBox['placement'] = isLeftHalf ? 'right' : 'left';

  let left = isLeftHalf ? anchor.x + gap : anchor.x - gap - panelSize.width;
  if (left + panelSize.width > viewport.width - safeInsets.horizontal) {
    left = anchor.x - gap - panelSize.width;
    placement = 'left';
  }
  if (left < safeInsets.horizontal) {
    left = anchor.x + gap;
    placement = 'right';
  }

  left = Math.max(
    safeInsets.horizontal,
    Math.min(viewport.width - panelSize.width - safeInsets.horizontal, left),
  );

  const preferredTop = anchor.y - panelSize.height * 0.52;
  const top = Math.max(safeInsets.top, Math.min(maxTop, preferredTop));

  return { left: Math.round(left), top: Math.round(top), placement };
}

interface DisposableLike {
  dispose?: () => void;
}

interface MaterialLike extends DisposableLike {
  map?: DisposableLike | null;
  bumpMap?: DisposableLike | null;
  roughnessMap?: DisposableLike | null;
  metalnessMap?: DisposableLike | null;
  normalMap?: DisposableLike | null;
  emissiveMap?: DisposableLike | null;
  alphaMap?: DisposableLike | null;
  aoMap?: DisposableLike | null;
}

interface Object3DLike {
  geometry?: DisposableLike;
  material?: MaterialLike | MaterialLike[];
  traverse: (cb: (obj: Object3DLike) => void) => void;
}

const TEXTURE_KEYS = [
  'map',
  'bumpMap',
  'roughnessMap',
  'metalnessMap',
  'normalMap',
  'emissiveMap',
  'alphaMap',
  'aoMap',
] as const;

/**
 * Recursively disposes GPU geometries, non-shared materials, and attached textures across a Three.js scene graph.
 * Tracks already-disposed instances to guarantee shared resources are never double-disposed.
 */
export function disposeObject3DResources(
  root: Object3DLike,
  sharedMaterials: ReadonlySet<unknown> = new Set(),
  sharedGeometries: ReadonlySet<unknown> = new Set(),
): DisposalReport {
  const seenGeo = new Set<DisposableLike>();
  const seenMat = new Set<MaterialLike>();
  const seenTex = new Set<DisposableLike>();

  let geometriesDisposed = 0;
  let materialsDisposed = 0;
  let texturesDisposed = 0;
  let skippedSharedMaterials = 0;

  root.traverse((obj) => {
    if (obj.geometry && !seenGeo.has(obj.geometry) && !sharedGeometries.has(obj.geometry)) {
      seenGeo.add(obj.geometry);
      if (typeof obj.geometry.dispose === 'function') {
        obj.geometry.dispose();
        geometriesDisposed += 1;
      }
    }

    if (obj.material) {
      const mats = Array.isArray(obj.material) ? obj.material : [obj.material];
      for (const mat of mats) {
        if (!mat || seenMat.has(mat)) continue;
        seenMat.add(mat);
        if (sharedMaterials.has(mat)) {
          skippedSharedMaterials += 1;
          continue;
        }
        for (const key of TEXTURE_KEYS) {
          const tex = mat[key];
          if (tex && !seenTex.has(tex) && typeof tex.dispose === 'function') {
            seenTex.add(tex);
            tex.dispose();
            texturesDisposed += 1;
          }
        }
        if (typeof mat.dispose === 'function') {
          mat.dispose();
          materialsDisposed += 1;
        }
      }
    }
  });

  return {
    geometriesDisposed,
    materialsDisposed,
    texturesDisposed,
    skippedSharedMaterials,
  };
}
