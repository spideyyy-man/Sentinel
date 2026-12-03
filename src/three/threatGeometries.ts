import * as THREE from 'three';
import type { PerspectiveSummary, ThreatPerspectiveId } from '../../shared/types';
import {
  computeOverviewLayout3D,
  computeThreatVisualState,
  MAX_FINDING_MARKERS_PER_SCENE,
  PHASE3_COLORS,
  type ThreatVisualState,
} from './sceneLifecycle';
import type { SharedMaterials } from './threatMaterials';
import { buildCinematicStage } from './cinematicStage';
import { createMotionPhase } from './motionTiming';
import { buildStudioDetail } from './studioDetail';
import type { VisualQuality } from './adaptiveResolution';

export { PHASE3_COLORS as SENTINEL_COLORS } from './sceneLifecycle';
export { createSharedMaterials, type SharedMaterials } from './threatMaterials';

export interface ThreatNodeHandle {
  id: ThreatPerspectiveId;
  tier: 'primary' | 'secondary';
  root: THREE.Group;
  contentGroup: THREE.Group;
  hitProxy: THREE.Mesh;
  parts: THREE.Object3D[];
  substructures: THREE.Object3D[];
  substructureOffsets: THREE.Vector3[];
  accentMaterial: THREE.MeshStandardMaterial;
  partialRing: THREE.Mesh;
  findingMarkers: THREE.InstancedMesh;
  markerAnchors: THREE.Vector3[];
  basePosition: THREE.Vector3;
  baseScale: number;
  labelYOffset: number;
  entranceProgress: number;
  entranceDurationSec: number;
  hasEnteredOverview: boolean;
  visualState: ThreatVisualState;
  applyVisualState: (summary?: PerspectiveSummary) => void;
  updateAnimation: (
    elapsed: number,
    entrance: number,
    hovered: boolean,
    focusedSubstructureIdx: number | null,
  ) => void;
}

export interface HeroContainerHandle {
  root: THREE.Group;
  scanRing: THREE.Mesh;
  threatDarts: { mesh: THREE.Mesh; baseRadius: number; angle: number; y: number; speed: number }[];
  signalBeads: { mesh: THREE.Mesh; curve: THREE.CatmullRomCurve3; offset: number }[];
  coreGroup: THREE.Group;
  update: (elapsed: number, scanningBoost: number, quality?: VisualQuality) => void;
}

// Module-level scratch objects to ensure zero per-frame GC allocations
const _dummy = new THREE.Object3D();
const _tmpColor = new THREE.Color();
const _tmpVec = new THREE.Vector3();

function easeOutCubic(t: number): number {
  const c = Math.max(0, Math.min(1, t));
  return 1 - Math.pow(1 - c, 3);
}

function easeOutQuint(t: number): number {
  const c = Math.max(0, Math.min(1, t));
  return 1 - Math.pow(1 - c, 5);
}

function severityToHex(sev: 'Critical' | 'High' | 'Medium' | 'Low'): number {
  if (sev === 'Critical') return PHASE3_COLORS.red;
  if (sev === 'High' || sev === 'Medium') return PHASE3_COLORS.amber;
  return PHASE3_COLORS.blue;
}

/**
 * Creates a beveled slotted architectural ring using ExtrudeGeometry (precision industrial silhouette).
 */
function createBeveledRingGeometry(
  innerRadius: number,
  outerRadius: number,
  depth: number,
  arcStart = 0,
  arcSpan = Math.PI * 2,
  segments = 36,
): THREE.ExtrudeGeometry {
  const shape = new THREE.Shape();
  const isFull = arcSpan >= Math.PI * 1.99;

  if (isFull) {
    shape.absarc(0, 0, outerRadius, 0, Math.PI * 2, false);
    const hole = new THREE.Path();
    hole.absarc(0, 0, innerRadius, 0, Math.PI * 2, true);
    shape.holes.push(hole);
  } else {
    shape.absarc(0, 0, outerRadius, arcStart, arcStart + arcSpan, false);
    shape.absarc(0, 0, innerRadius, arcStart + arcSpan, arcStart, true);
    shape.closePath();
  }

  const geom = new THREE.ExtrudeGeometry(shape, {
    depth,
    curveSegments: segments,
    bevelEnabled: true,
    bevelThickness: Math.min(0.028, depth * 0.35),
    bevelSize: Math.min(0.024, (outerRadius - innerRadius) * 0.25),
    bevelSegments: 2,
  });
  geom.center();
  return geom;
}

/**
 * Creates a precision machined rotor ring with architectural relief notches (NOT a toy cog/gear).
 */
function createPrecisionRotorGeometry(
  innerRadius: number,
  outerRadius: number,
  notches: number,
  depth: number,
): THREE.ExtrudeGeometry {
  const shape = new THREE.Shape();
  const step = (Math.PI * 2) / notches;
  const rMid = outerRadius * 0.91;

  for (let i = 0; i < notches; i++) {
    const a0 = i * step;
    const a1 = a0 + step * 0.14;
    const a2 = a0 + step * 0.62;
    const a3 = a0 + step * 0.76;
    const x0 = Math.cos(a0) * rMid;
    const y0 = Math.sin(a0) * rMid;
    if (i === 0) shape.moveTo(x0, y0);
    else shape.lineTo(x0, y0);
    shape.lineTo(Math.cos(a1) * outerRadius, Math.sin(a1) * outerRadius);
    shape.lineTo(Math.cos(a2) * outerRadius, Math.sin(a2) * outerRadius);
    shape.lineTo(Math.cos(a3) * rMid, Math.sin(a3) * rMid);
  }
  shape.closePath();

  const hole = new THREE.Path();
  hole.absarc(0, 0, innerRadius, 0, Math.PI * 2, true);
  shape.holes.push(hole);

  const geom = new THREE.ExtrudeGeometry(shape, {
    depth,
    bevelEnabled: true,
    bevelThickness: 0.024,
    bevelSize: 0.018,
    bevelSegments: 2,
  });
  geom.center();
  return geom;
}

/**
 * Creates a chamfered regular polygon plate with optional inner cutout aperture.
 */
function createChamferedPolygonGeometry(
  sides: number,
  radius: number,
  depth: number,
  innerHoleRadius = 0,
): THREE.ExtrudeGeometry {
  const shape = new THREE.Shape();
  for (let i = 0; i < sides; i++) {
    const a = (i / sides) * Math.PI * 2 + Math.PI / sides;
    const x = Math.cos(a) * radius;
    const y = Math.sin(a) * radius;
    if (i === 0) shape.moveTo(x, y);
    else shape.lineTo(x, y);
  }
  shape.closePath();

  if (innerHoleRadius > 0) {
    const hole = new THREE.Path();
    for (let i = sides - 1; i >= 0; i--) {
      const a = (i / sides) * Math.PI * 2 + Math.PI / sides;
      const x = Math.cos(a) * innerHoleRadius;
      const y = Math.sin(a) * innerHoleRadius;
      if (i === sides - 1) hole.moveTo(x, y);
      else hole.lineTo(x, y);
    }
    hole.closePath();
    shape.holes.push(hole);
  }

  const geom = new THREE.ExtrudeGeometry(shape, {
    depth,
    bevelEnabled: true,
    bevelThickness: Math.min(0.032, depth * 0.4),
    bevelSize: 0.026,
    bevelSegments: 2,
  });
  geom.center();
  return geom;
}

/**
 * Creates an angular fractured crystalline monolith via custom extruded asymmetric profile.
 */
function createFracturedMonolithGeometry(
  width: number,
  height: number,
  depth: number,
  seed: number,
): THREE.ExtrudeGeometry {
  const s = (n: number) => Math.sin(seed * 12.7 + n * 4.3) * 0.16;
  const shape = new THREE.Shape();
  shape.moveTo(-width * (0.45 + s(1)), -height * 0.5);
  shape.lineTo(width * (0.42 + s(2)), -height * (0.44 + s(3)));
  shape.lineTo(width * (0.52 + s(4)), height * (0.18 + s(5)));
  shape.lineTo(width * (0.14 + s(6)), height * 0.52);
  shape.lineTo(-width * (0.36 + s(7)), height * (0.38 + s(8)));
  shape.lineTo(-width * (0.54 + s(9)), -height * (0.08 + s(10)));
  shape.closePath();

  const geom = new THREE.ExtrudeGeometry(shape, {
    depth,
    bevelEnabled: true,
    bevelThickness: 0.04,
    bevelSize: 0.032,
    bevelSegments: 1,
  });
  geom.center();
  return geom;
}

/**
 * Creates an InstancedMesh for capped real finding markers (up to 12) + initializes all hidden until data arrives.
 */
function createFindingMarkersMesh(markerGeo: THREE.BufferGeometry): THREE.InstancedMesh {
  const markerMat = new THREE.MeshStandardMaterial({
    color: 0xffffff,
    emissive: new THREE.Color(0x161616),
    emissiveIntensity: 0.28,
    metalness: 0.38,
    roughness: 0.28,
  });
  const inst = new THREE.InstancedMesh(markerGeo, markerMat, MAX_FINDING_MARKERS_PER_SCENE);
  inst.count = 0;
  inst.frustumCulled = false;
  inst.renderOrder = 4;
  return inst;
}

function updateMarkersForState(
  inst: THREE.InstancedMesh,
  anchors: THREE.Vector3[],
  state: ThreatVisualState,
): void {
  const count = Math.min(state.activeMarkerCount, anchors.length, MAX_FINDING_MARKERS_PER_SCENE);
  inst.count = count;
  if (count === 0) return;

  for (let i = 0; i < count; i++) {
    const pos = anchors[i];
    const sev = state.markerSeverities[i] || 'Low';
    const scale = sev === 'Critical' ? 1.18 : sev === 'High' ? 1.02 : 0.86;
    _dummy.position.copy(pos);
    _dummy.rotation.set(i * 0.6, i * 0.9, 0);
    _dummy.scale.setScalar(scale);
    _dummy.updateMatrix();
    inst.setMatrixAt(i, _dummy.matrix);
    _tmpColor.setHex(severityToHex(sev));
    inst.setColorAt(i, _tmpColor);
  }

  inst.instanceMatrix.needsUpdate = true;
  if (inst.instanceColor) inst.instanceColor.needsUpdate = true;
}

/**
 * Builds the refined Hero Application Architecture showcase for the Home & Scanning screens.
 */
export function buildHeroContainer(materials: SharedMaterials): HeroContainerHandle {
  const root = new THREE.Group();
  const studioStage = buildCinematicStage(materials);
  const motionPhase = createMotionPhase();
  root.add(studioStage.root);
  const studioDetail = buildStudioDetail(materials);
  root.add(studioDetail.root);
  const coreGroup = new THREE.Group();
  root.add(coreGroup);

  // 1. Outer smoked-glass architectural enclosure + beveled corner rails
  const outerBoxGeo = new THREE.BoxGeometry(3.4, 3.4, 3.4);
  const outerGlass = new THREE.Mesh(outerBoxGeo, materials.smokedGlass);
  outerGlass.renderOrder = 10;
  coreGroup.add(outerGlass);

  const outerEdges = new THREE.LineSegments(new THREE.EdgesGeometry(outerBoxGeo), materials.edgeLine);
  coreGroup.add(outerEdges);

  // Beveled corner brackets via InstancedMesh (8 precision corner anchors)
  const cornerGeo = createChamferedPolygonGeometry(4, 0.22, 0.22);
  const cornersInst = new THREE.InstancedMesh(cornerGeo, materials.satinTitanium, 8);
  cornersInst.frustumCulled = false;
  let cIdx = 0;
  for (const x of [-1.7, 1.7]) {
    for (const y of [-1.7, 1.7]) {
      for (const z of [-1.7, 1.7]) {
        _dummy.position.set(x, y, z);
        _dummy.rotation.set(0, 0, Math.PI / 4);
        _dummy.scale.setScalar(1);
        _dummy.updateMatrix();
        cornersInst.setMatrixAt(cIdx++, _dummy.matrix);
      }
    }
  }
  cornersInst.instanceMatrix.needsUpdate = true;
  coreGroup.add(cornersInst);

  // 2. Frontend Layer (chamfered layered glass + anodized frame)
  const fePlateGeo = createChamferedPolygonGeometry(4, 1.32, 0.08);
  fePlateGeo.rotateX(Math.PI / 2);
  fePlateGeo.rotateY(Math.PI / 4);
  const fePlateMain = new THREE.Mesh(fePlateGeo, materials.darkMetal);
  fePlateMain.position.set(0, 0.96, 0.16);
  coreGroup.add(fePlateMain);

  const feGlass = new THREE.Mesh(fePlateGeo.clone(), materials.smokedGlassSoft);
  feGlass.scale.set(0.86, 0.6, 0.86);
  feGlass.position.set(0, 1.12, 0.16);
  feGlass.renderOrder = 7;
  coreGroup.add(feGlass);

  const feTrim = new THREE.Mesh(new THREE.BoxGeometry(1.78, 0.032, 0.055), materials.accentBlue);
  feTrim.position.set(0, 1.02, 1.06);
  coreGroup.add(feTrim);

  // 3. Backend Logic Core (LatheGeometry precision spindle + chamfered stator rings)
  const lathePts = [
    new THREE.Vector2(0.0, -0.48),
    new THREE.Vector2(0.32, -0.32),
    new THREE.Vector2(0.48, -0.08),
    new THREE.Vector2(0.48, 0.08),
    new THREE.Vector2(0.32, 0.32),
    new THREE.Vector2(0.0, 0.48),
  ];
  const backendCore = new THREE.Mesh(new THREE.LatheGeometry(lathePts, 8), materials.satinTitanium);
  backendCore.position.set(0, 0.04, 0);
  coreGroup.add(backendCore);

  const backendHaloGeo = createBeveledRingGeometry(0.76, 0.94, 0.08, 0, Math.PI * 2, 32);
  const backendHalo = new THREE.Mesh(backendHaloGeo, materials.brushedMetal);
  backendHalo.rotation.x = Math.PI / 2;
  backendHalo.position.set(0, 0.04, 0);
  coreGroup.add(backendHalo);

  // 4. Database Vault (3 beveled hexagonal data platters + mint integrity ring)
  const dbPlatterGeo = createChamferedPolygonGeometry(6, 0.78, 0.12);
  dbPlatterGeo.rotateX(Math.PI / 2);
  for (let i = 0; i < 3; i++) {
    const disk = new THREE.Mesh(dbPlatterGeo, i === 1 ? materials.brushedMetal : materials.darkMetal);
    disk.position.set(0, -0.78 - i * 0.22, -0.1);
    coreGroup.add(disk);
  }
  const dbAccentRing = new THREE.Mesh(
    createBeveledRingGeometry(0.78, 0.84, 0.035, 0, Math.PI * 2, 32),
    materials.accentMint,
  );
  dbAccentRing.rotation.x = Math.PI / 2;
  dbAccentRing.position.set(0, -0.78, -0.1);
  coreGroup.add(dbAccentRing);

  // 5. Curved API Conduits + traveling telemetry signal beads
  const conduitCurves = [
    new THREE.CatmullRomCurve3([
      new THREE.Vector3(-0.68, 0.92, 0.16),
      new THREE.Vector3(-0.98, 0.42, 0.08),
      new THREE.Vector3(-0.56, 0.04, 0),
    ]),
    new THREE.CatmullRomCurve3([
      new THREE.Vector3(0.68, 0.92, 0.16),
      new THREE.Vector3(0.98, 0.42, 0.08),
      new THREE.Vector3(0.56, 0.04, 0),
    ]),
    new THREE.CatmullRomCurve3([
      new THREE.Vector3(0, -0.34, 0),
      new THREE.Vector3(0.42, -0.56, -0.06),
      new THREE.Vector3(0, -0.78, -0.1),
    ]),
  ];
  const beadGeo = new THREE.OctahedronGeometry(0.055, 0);
  const signalBeads: HeroContainerHandle['signalBeads'] = [];
  conduitCurves.forEach((curve, i) => {
    const tube = new THREE.Mesh(new THREE.TubeGeometry(curve, 18, 0.024, 8, false), materials.accentBlue);
    coreGroup.add(tube);
    const bead = new THREE.Mesh(beadGeo, materials.accentMint);
    coreGroup.add(bead);
    signalBeads.push({ mesh: bead, curve, offset: i * 0.33 });
  });

  // 6. Dual Calibrated Perimeter Rings (Mint scanning perimeter + outer titanium reticle)
  const scanRing = new THREE.Mesh(
    createBeveledRingGeometry(2.58, 2.68, 0.045, 0, Math.PI * 2, 48),
    materials.accentMint,
  );
  scanRing.rotation.x = Math.PI / 2.25;
  root.add(scanRing);

  const outerArcA = new THREE.Mesh(
    createBeveledRingGeometry(2.9, 2.98, 0.035, 0.15, Math.PI * 0.82, 24),
    materials.brushedMetal,
  );
  outerArcA.rotation.x = Math.PI / 2.25;
  root.add(outerArcA);

  const outerArcB = new THREE.Mesh(
    createBeveledRingGeometry(2.9, 2.98, 0.035, Math.PI + 0.15, Math.PI * 0.82, 24),
    materials.brushedMetal,
  );
  outerArcB.rotation.x = Math.PI / 2.25;
  root.add(outerArcB);

  // 7. Approaching External Attack Vectors (controlled red/amber darts halting at perimeter)
  const dartGeo = new THREE.ConeGeometry(0.08, 0.34, 4);
  dartGeo.rotateX(Math.PI / 2);
  const threatDarts: HeroContainerHandle['threatDarts'] = [];
  const dartCount = 8;
  for (let i = 0; i < dartCount; i++) {
    const angle = (i / dartCount) * Math.PI * 2 + 0.3;
    const dart = new THREE.Mesh(dartGeo, i % 2 === 0 ? materials.accentRed : materials.accentAmber);
    const y = ((i % 3) - 1) * 0.68;
    const baseRadius = 3.15 + (i % 2) * 0.5;
    dart.position.set(Math.cos(angle) * baseRadius, y, Math.sin(angle) * baseRadius);
    dart.lookAt(0, y * 0.25, 0);
    root.add(dart);
    threatDarts.push({ mesh: dart, baseRadius, angle, y, speed: 0.36 + (i % 3) * 0.12 });
  }

  return {
    root,
    scanRing,
    threatDarts,
    signalBeads,
    coreGroup,
    update: (elapsed: number, scanningBoost: number, quality: VisualQuality = 'balanced') => {
      studioStage.update(elapsed, scanningBoost);
      studioDetail.update(elapsed, scanningBoost, quality);
      const phase = motionPhase.update(elapsed, scanningBoost);
      coreGroup.rotation.y = phase * 0.15;
      coreGroup.position.y = Math.sin(elapsed * 0.85) * 0.07;
      scanRing.rotation.z = phase * 0.36;
      outerArcA.rotation.z = -phase * 0.14;
      outerArcB.rotation.z = -phase * 0.14;
      scanRing.scale.setScalar(1 + scanningBoost * 0.14 * Math.sin(elapsed * 4.5));

      for (const sb of signalBeads) {
        const t = (phase * 0.42 + sb.offset) % 1;
        sb.curve.getPointAt(t, sb.mesh.position);
      }

      for (const d of threatDarts) {
        const cycle = (elapsed * d.speed) % 1;
        const radius = d.baseRadius + 1.15 * (1 - cycle);
        d.mesh.position.set(Math.cos(d.angle) * radius, d.y, Math.sin(d.angle) * radius);
        d.mesh.lookAt(0, d.y * 0.2, 0);
      }
    },
  };
}

/**
 * Builds all 6 genuinely distinct composite procedural 3D threat environments
 * with unique entrance choreography, real data-driven markers, partial-coverage indicators,
 * and addressable substructures for Classification Detail focus.
 */
export function buildThreatEnvironments(
  materials: SharedMaterials,
  summaries?: Record<ThreatPerspectiveId, PerspectiveSummary>,
  aspect = 1.6,
): ThreatNodeHandle[] {
  const layout = computeOverviewLayout3D(aspect);
  const handles: ThreatNodeHandle[] = [];

  const createAccentMat = (state: ThreatVisualState) => {
    const emissiveCol = new THREE.Color(state.accentHex).multiplyScalar(0.55);
    return new THREE.MeshStandardMaterial({
      color: state.accentHex,
      emissive: emissiveCol,
      emissiveIntensity: state.isCalm ? 0.24 : 0.3 + state.intensity * 0.22,
      metalness: 0.46,
      roughness: 0.3,
    });
  };

  const createPartialRing = (radius: number, visible: boolean) => {
    const ringMat = new THREE.MeshStandardMaterial({
      color: PHASE3_COLORS.amber,
      emissive: new THREE.Color(PHASE3_COLORS.amber),
      emissiveIntensity: 0.28,
      metalness: 0.4,
      roughness: 0.3,
      transparent: true,
      opacity: 0.72,
    });
    const ring = new THREE.Mesh(
      createBeveledRingGeometry(radius, radius + 0.045, 0.028, 0.2, Math.PI * 1.45, 32),
      ringMat,
    );
    ring.rotation.x = Math.PI / 2;
    ring.position.y = -0.92;
    ring.visible = visible;
    return ring;
  };

  const createHitProxy = (id: ThreatPerspectiveId, radius: number): THREE.Mesh => {
    const proxy = new THREE.Mesh(new THREE.SphereGeometry(radius, 12, 12), materials.proxyMat);
    proxy.layers.set(1);
    proxy.userData.perspectiveId = id;
    return proxy;
  };

  // =========================================================================
  // 1. PRIMARY — USER THREATS: Identity Protection Mechanism
  // Layered concentric beveled rings, LatheGeometry identity core,
  // protective translucent glass arcs, orbiting account/session satellites.
  // Unique entrance (1.05s): Core materializes first, then concentric rings
  // glide inward and lock sequentially into precision orbital alignment.
  // =========================================================================
  {
    const id: ThreatPerspectiveId = 'user';
    const visualState = computeThreatVisualState(summaries?.[id]);
    const accentMaterial = createAccentMat(visualState);
    const root = new THREE.Group();
    const contentGroup = new THREE.Group();
    root.add(contentGroup);

    const parts: THREE.Object3D[] = [];
    const substructures: THREE.Object3D[] = [];
    const substructureOffsets: THREE.Vector3[] = [];

    // Substructure 0: LatheGeometry sculpted identity core
    const coreProfile = [
      new THREE.Vector2(0.0, -0.44),
      new THREE.Vector2(0.24, -0.34),
      new THREE.Vector2(0.36, -0.12),
      new THREE.Vector2(0.3, 0.0),
      new THREE.Vector2(0.38, 0.14),
      new THREE.Vector2(0.22, 0.36),
      new THREE.Vector2(0.0, 0.44),
    ];
    const identityCore = new THREE.Mesh(new THREE.LatheGeometry(coreProfile, 16), materials.satinTitanium);
    const coreEdges = new THREE.LineSegments(new THREE.EdgesGeometry(identityCore.geometry, 28), materials.edgeLine);
    identityCore.add(coreEdges);
    contentGroup.add(identityCore);
    parts.push(identityCore);
    substructures.push(identityCore);
    substructureOffsets.push(new THREE.Vector3(0, 0.05, 0));

    // Substructures 1..3: Concentric beveled identity protection rings (with precision gaps)
    const ringConfigs = [
      { rIn: 0.62, rOut: 0.72, depth: 0.08, span: Math.PI * 1.72, rot: [Math.PI / 2.3, 0.25, 0] as const, mat: accentMaterial },
      { rIn: 0.88, rOut: 0.99, depth: 0.075, span: Math.PI * 1.55, rot: [0.55, Math.PI / 3.2, 0.2] as const, mat: materials.brushedMetal },
      { rIn: 1.14, rOut: 1.24, depth: 0.06, span: Math.PI * 1.84, rot: [-0.48, -0.52, Math.PI / 2.2] as const, mat: materials.darkMetal },
    ];
    ringConfigs.forEach((cfg) => {
      const ringGeo = createBeveledRingGeometry(cfg.rIn, cfg.rOut, cfg.depth, 0.18, cfg.span, 32);
      const ring = new THREE.Mesh(ringGeo, cfg.mat);
      ring.rotation.set(cfg.rot[0], cfg.rot[1], cfg.rot[2]);
      contentGroup.add(ring);
      parts.push(ring);
      substructures.push(ring);
      substructureOffsets.push(new THREE.Vector3(0, 0, 0));
    });

    // Substructure 4: Protective smoked-glass hemispherical shield arcs
    const shieldGroup = new THREE.Group();
    const shieldGeo = new THREE.SphereGeometry(0.56, 20, 14, 0, Math.PI * 1.35, 0.3, Math.PI - 0.6);
    const shieldA = new THREE.Mesh(shieldGeo, materials.smokedGlass);
    shieldA.renderOrder = 6;
    const shieldB = new THREE.Mesh(shieldGeo, materials.smokedGlassSoft);
    shieldB.rotation.y = Math.PI;
    shieldB.renderOrder = 6;
    shieldGroup.add(shieldA, shieldB);
    contentGroup.add(shieldGroup);
    parts.push(shieldGroup);
    substructures.push(shieldGroup);
    substructureOffsets.push(new THREE.Vector3(0, 0.12, 0));

    // Substructure 5: Orbiting session/account satellite pods + subtle orbital pathway
    const satGroup = new THREE.Group();
    const satGeo = createChamferedPolygonGeometry(6, 0.11, 0.08);
    const satCoords: [number, number, number][] = [
      [1.04, 0.42, 0.22],
      [-1.02, -0.34, 0.36],
      [0.24, -0.96, -0.44],
      [-0.38, 0.88, -0.46],
    ];
    satCoords.forEach((c) => {
      const pod = new THREE.Mesh(satGeo, materials.satinTitanium);
      pod.position.set(c[0], c[1], c[2]);
      satGroup.add(pod);
    });
    contentGroup.add(satGroup);
    parts.push(satGroup);
    substructures.push(satGroup);
    substructureOffsets.push(new THREE.Vector3(0.18, 0.05, 0));

    // Data-driven capped finding markers along orbital perimeter
    const markerAnchors: THREE.Vector3[] = [];
    for (let i = 0; i < MAX_FINDING_MARKERS_PER_SCENE; i++) {
      const a = (i / MAX_FINDING_MARKERS_PER_SCENE) * Math.PI * 2;
      const r = i % 2 === 0 ? 0.78 : 1.08;
      markerAnchors.push(new THREE.Vector3(Math.cos(a) * r, Math.sin(a * 2) * 0.36, Math.sin(a) * r));
    }
    const findingMarkers = createFindingMarkersMesh(new THREE.OctahedronGeometry(0.072, 0));
    updateMarkersForState(findingMarkers, markerAnchors, visualState);
    contentGroup.add(findingMarkers);

    const partialRing = createPartialRing(1.26, visualState.isPartialCoverage);
    contentGroup.add(partialRing);

    const hitProxy = createHitProxy(id, 1.46);
    root.add(hitProxy);

    const cfg = layout[id];
    root.position.set(...cfg.pos);
    root.scale.setScalar(cfg.scale);

    const handle: ThreatNodeHandle = {
      id,
      tier: cfg.tier,
      root,
      contentGroup,
      hitProxy,
      parts,
      substructures,
      substructureOffsets,
      accentMaterial,
      partialRing,
      findingMarkers,
      markerAnchors,
      basePosition: new THREE.Vector3(...cfg.pos),
      baseScale: cfg.scale,
      labelYOffset: cfg.labelYOffset,
      entranceProgress: 0,
      entranceDurationSec: 1.05,
      hasEnteredOverview: false,
      visualState,
      applyVisualState: (summary) => {
        const next = computeThreatVisualState(summary);
        handle.visualState = next;
        accentMaterial.color.setHex(next.accentHex);
        accentMaterial.emissive.setHex(next.accentHex).multiplyScalar(0.55);
        accentMaterial.emissiveIntensity = next.isCalm ? 0.24 : 0.3 + next.intensity * 0.22;
        partialRing.visible = next.isPartialCoverage;
        updateMarkersForState(findingMarkers, markerAnchors, next);
      },
      updateAnimation: (elapsed, entrance, hovered, focusedSubIdx) => {
        const e = easeOutCubic(entrance);
        const speed = (hovered ? 0.44 : 0.18) * (handle.visualState.isCalm ? 0.72 : 1 + handle.visualState.intensity * 0.35);

        // Core rises & locks in first
        const coreE = easeOutQuint(Math.min(1, entrance / 0.55));
        identityCore.scale.setScalar(0.35 + 0.65 * coreE);
        identityCore.rotation.y = elapsed * 0.28;

        // Concentric rings glide inward & lock sequentially
        for (let i = 1; i <= 3; i++) {
          const ring = parts[i];
          const localE = easeOutCubic((entrance - i * 0.14) / 0.58);
          const assembleScale = 1.52 - 0.52 * localE;
          const subBoost = focusedSubIdx !== null && focusedSubIdx % substructures.length === i ? 1.09 : 1;
          ring.scale.setScalar(assembleScale * subBoost);
          ring.rotation.z = elapsed * speed * (i % 2 === 0 ? 1 : -1) + (1 - localE) * 0.85;
        }

        // Shield glass arcs settle softly around core
        shieldGroup.rotation.y = -elapsed * 0.16;
        shieldGroup.scale.setScalar(0.65 + 0.35 * e);

        // Satellites orbit cleanly
        satGroup.rotation.y = elapsed * (hovered ? 0.34 : 0.16);
        satGroup.scale.setScalar(0.4 + 0.6 * e);

        findingMarkers.rotation.y = elapsed * 0.14;
      },
    };
    handles.push(handle);
  }

  // =========================================================================
  // 2. PRIMARY — HACKER THREATS: Fractured Attack Surface
  // Angular fractured monoliths around an exposed core, directional attack
  // vector conduits with traveling pulses, crisp beveled edge silhouettes.
  // Unique entrance (1.15s): Monoliths fracture outward along fault axes,
  // exposing the inner application surface before attack vectors ignite.
  // =========================================================================
  {
    const id: ThreatPerspectiveId = 'hacker';
    const visualState = computeThreatVisualState(summaries?.[id]);
    const accentMaterial = createAccentMat(visualState);
    const root = new THREE.Group();
    const contentGroup = new THREE.Group();
    root.add(contentGroup);

    const parts: THREE.Object3D[] = [];
    const substructures: THREE.Object3D[] = [];
    const substructureOffsets: THREE.Vector3[] = [];

    // Exposed central application core (chamfered icosahedron + emissive seam ring)
    const exposedCore = new THREE.Mesh(new THREE.OctahedronGeometry(0.42, 0), materials.satinTitanium);
    const coreSeam = new THREE.Mesh(
      createBeveledRingGeometry(0.48, 0.54, 0.035, 0, Math.PI * 2, 24),
      accentMaterial,
    );
    coreSeam.rotation.x = Math.PI / 3;
    exposedCore.add(coreSeam);
    contentGroup.add(exposedCore);
    parts.push(exposedCore);
    substructures.push(exposedCore);
    substructureOffsets.push(new THREE.Vector3(0, 0, 0));

    // 5 fractured angular crystalline monoliths orbiting the breach plane
    const shardSpecs: { pos: [number, number, number]; rot: [number, number, number]; w: number; h: number; d: number; mat: THREE.Material }[] = [
      { pos: [-0.74, 0.42, 0.24], rot: [0.35, -0.45, 0.28], w: 0.64, h: 0.92, d: 0.24, mat: materials.brushedMetal },
      { pos: [0.76, 0.34, -0.18], rot: [-0.28, 0.55, -0.35], w: 0.58, h: 0.86, d: 0.22, mat: materials.darkMetal },
      { pos: [-0.52, -0.66, -0.26], rot: [0.62, 0.25, -0.42], w: 0.68, h: 0.72, d: 0.2, mat: materials.darkMetal },
      { pos: [0.64, -0.58, 0.32], rot: [-0.45, -0.32, 0.52], w: 0.56, h: 0.78, d: 0.22, mat: materials.brushedMetal },
      { pos: [0.06, 0.84, -0.36], rot: [0.22, 0.7, 0.14], w: 0.72, h: 0.56, d: 0.2, mat: materials.smokedGlass },
    ];
    const shards: { mesh: THREE.Mesh; settled: THREE.Vector3; compressed: THREE.Vector3 }[] = [];
    shardSpecs.forEach((spec, idx) => {
      const geo = createFracturedMonolithGeometry(spec.w, spec.h, spec.d, idx + 1);
      const shard = new THREE.Mesh(geo, spec.mat);
      if (spec.mat === materials.smokedGlass) shard.renderOrder = 6;
      const edgeLines = new THREE.LineSegments(new THREE.EdgesGeometry(geo, 20), materials.edgeLine);
      shard.add(edgeLines);
      shard.position.set(...spec.pos);
      shard.rotation.set(...spec.rot);
      contentGroup.add(shard);
      parts.push(shard);
      substructures.push(shard);
      substructureOffsets.push(new THREE.Vector3(spec.pos[0] * 0.28, spec.pos[1] * 0.28, 0));
      shards.push({
        mesh: shard,
        settled: new THREE.Vector3(...spec.pos),
        compressed: new THREE.Vector3(spec.pos[0] * 0.32, spec.pos[1] * 0.32, spec.pos[2] * 0.32),
      });
    });

    // 3 directional curved attack vector conduits + traveling impulse nodes
    const pathCurves = [
      new THREE.CatmullRomCurve3([
        new THREE.Vector3(-1.32, 0.68, 0.48),
        new THREE.Vector3(-0.56, 0.22, 0.26),
        new THREE.Vector3(0.0, 0.02, 0.05),
      ]),
      new THREE.CatmullRomCurve3([
        new THREE.Vector3(1.28, 0.72, 0.34),
        new THREE.Vector3(0.46, 0.18, 0.08),
        new THREE.Vector3(0.0, -0.02, -0.02),
      ]),
      new THREE.CatmullRomCurve3([
        new THREE.Vector3(0.95, -0.92, -0.45),
        new THREE.Vector3(0.28, -0.34, -0.14),
        new THREE.Vector3(0.0, 0.0, 0.0),
      ]),
    ];
    const vectorGroup = new THREE.Group();
    const pulseSpheres: { mesh: THREE.Mesh; curve: THREE.CatmullRomCurve3; offset: number }[] = [];
    const pulseGeo = new THREE.OctahedronGeometry(0.072, 0);
    pathCurves.forEach((curve, idx) => {
      const tube = new THREE.Mesh(new THREE.TubeGeometry(curve, 22, 0.02, 8, false), accentMaterial);
      vectorGroup.add(tube);
      const pulse = new THREE.Mesh(pulseGeo, accentMaterial);
      vectorGroup.add(pulse);
      pulseSpheres.push({ mesh: pulse, curve, offset: idx * 0.34 });
    });
    contentGroup.add(vectorGroup);

    // Data-driven capped finding markers positioned along fracture fault lines
    const markerAnchors: THREE.Vector3[] = [
      new THREE.Vector3(-0.52, 0.34, 0.42),
      new THREE.Vector3(0.56, 0.26, 0.35),
      new THREE.Vector3(-0.36, -0.48, 0.32),
      new THREE.Vector3(0.48, -0.42, 0.44),
      new THREE.Vector3(0.04, 0.62, 0.26),
      new THREE.Vector3(-0.92, 0.14, 0.16),
      new THREE.Vector3(0.94, -0.12, 0.18),
      new THREE.Vector3(-0.18, -0.78, -0.14),
      new THREE.Vector3(0.32, 0.66, -0.18),
      new THREE.Vector3(-0.66, -0.22, -0.34),
      new THREE.Vector3(0.68, 0.48, -0.28),
      new THREE.Vector3(0.0, -0.58, 0.48),
    ];
    const findingMarkers = createFindingMarkersMesh(new THREE.TetrahedronGeometry(0.085, 0));
    updateMarkersForState(findingMarkers, markerAnchors, visualState);
    contentGroup.add(findingMarkers);

    const partialRing = createPartialRing(1.32, visualState.isPartialCoverage);
    contentGroup.add(partialRing);

    const hitProxy = createHitProxy(id, 1.54);
    root.add(hitProxy);

    const cfg = layout[id];
    root.position.set(...cfg.pos);
    root.scale.setScalar(cfg.scale);

    const handle: ThreatNodeHandle = {
      id,
      tier: cfg.tier,
      root,
      contentGroup,
      hitProxy,
      parts,
      substructures,
      substructureOffsets,
      accentMaterial,
      partialRing,
      findingMarkers,
      markerAnchors,
      basePosition: new THREE.Vector3(...cfg.pos),
      baseScale: cfg.scale,
      labelYOffset: cfg.labelYOffset,
      entranceProgress: 0,
      entranceDurationSec: 1.15,
      hasEnteredOverview: false,
      visualState,
      applyVisualState: (summary) => {
        const next = computeThreatVisualState(summary);
        handle.visualState = next;
        accentMaterial.color.setHex(next.accentHex);
        accentMaterial.emissive.setHex(next.accentHex).multiplyScalar(0.55);
        accentMaterial.emissiveIntensity = next.isCalm ? 0.22 : 0.32 + next.intensity * 0.22;
        partialRing.visible = next.isPartialCoverage;
        updateMarkersForState(findingMarkers, markerAnchors, next);
      },
      updateAnimation: (elapsed, entrance, hovered, focusedSubIdx) => {
        // Fracture outward from tight monolith cluster to expose core
        const fractureE = easeOutQuint(Math.min(1, entrance / 0.78));
        const vectorE = easeOutCubic(Math.max(0, (entrance - 0.35) / 0.65));

        exposedCore.rotation.y = elapsed * (hovered ? 0.46 : 0.22);
        coreSeam.rotation.z = -elapsed * 0.35;

        shards.forEach((s, idx) => {
          const isFocusedSub = focusedSubIdx !== null && focusedSubIdx % substructures.length === idx + 1;
          const hoverPush = hovered ? 1.07 : 1.0;
          const subPush = isFocusedSub ? 1.14 : 1.0;
          _tmpVec.lerpVectors(s.compressed, s.settled, fractureE).multiplyScalar(hoverPush * subPush);
          _tmpVec.y += Math.sin(elapsed * 0.9 + idx * 1.3) * 0.035;
          s.mesh.position.copy(_tmpVec);
          s.mesh.rotation.y = shardSpecs[idx].rot[1] + Math.sin(elapsed * 0.45 + idx) * 0.14;
        });

        vectorGroup.scale.setScalar(0.01 + 0.99 * vectorE);
        const pulseSpeed = (hovered ? 0.56 : 0.28) * (handle.visualState.isCalm ? 0.5 : 1 + handle.visualState.intensity * 0.35);
        for (const ps of pulseSpheres) {
          const t = (elapsed * pulseSpeed + ps.offset) % 1;
          ps.curve.getPointAt(t, ps.mesh.position);
          ps.mesh.scale.setScalar(handle.visualState.isCalm ? 0.6 : 1);
        }
      },
    };
    handles.push(handle);
  }

  // =========================================================================
  // 3. PRIMARY — BUSINESS THREATS: Precision Industrial Operational Mechanism
  // Concentric chamfered architectural stator rings, dual counter-rotating
  // precision caliper arcs, machined operational spindle, and glowing
  // transaction pathways (zero cartoon gear teeth).
  // =========================================================================
  {
    const id: ThreatPerspectiveId = 'business';
    const visualState = computeThreatVisualState(summaries?.[id]);
    const accentMaterial = createAccentMat(visualState);
    const root = new THREE.Group();
    const contentGroup = new THREE.Group();
    root.add(contentGroup);

    const parts: THREE.Object3D[] = [];
    const substructures: THREE.Object3D[] = [];
    const substructureOffsets: THREE.Vector3[] = [];

    // Primary precision machined operational stator ring + recessed spindle
    const mainRotor = new THREE.Group();
    const outerStator = new THREE.Mesh(
      createBeveledRingGeometry(0.58, 0.82, 0.14, 0, Math.PI * 2, 40),
      materials.brushedMetal,
    );
    const innerCalipersA = new THREE.Mesh(
      createBeveledRingGeometry(0.36, 0.5, 0.12, 0.12, Math.PI * 0.78, 24),
      materials.darkMetal,
    );
    const innerCalipersB = new THREE.Mesh(
      createBeveledRingGeometry(0.36, 0.5, 0.12, Math.PI + 0.12, Math.PI * 0.78, 24),
      materials.darkMetal,
    );
    const mainSpindle = new THREE.Mesh(
      new THREE.CylinderGeometry(0.18, 0.22, 0.36, 16),
      materials.satinTitanium,
    );
    mainSpindle.rotation.x = Math.PI / 2;
    mainRotor.add(outerStator, innerCalipersA, innerCalipersB, mainSpindle);
    mainRotor.position.set(-0.22, 0.08, 0);
    contentGroup.add(mainRotor);
    parts.push(mainRotor);
    substructures.push(mainRotor);
    substructureOffsets.push(new THREE.Vector3(-0.2, 0.06, 0));

    // Secondary interlocking precision turbine housing (chamfered octagonal ring + brushed hub)
    const subRotor = new THREE.Group();
    const subFrame = new THREE.Mesh(
      createChamferedPolygonGeometry(8, 0.52, 0.12, 0.28),
      materials.darkMetal,
    );
    const subHub = new THREE.Mesh(
      createBeveledRingGeometry(0.14, 0.24, 0.16, 0, Math.PI * 2, 24),
      materials.satinTitanium,
    );
    subRotor.add(subFrame, subHub);
    subRotor.position.set(0.76, -0.34, 0.1);
    contentGroup.add(subRotor);
    parts.push(subRotor);
    substructures.push(subRotor);
    substructureOffsets.push(new THREE.Vector3(0.28, -0.14, 0));

    // Upper workflow validation ring (slotted precision accent ring)
    const upperRing = new THREE.Mesh(
      createBeveledRingGeometry(0.24, 0.42, 0.11, 0.2, Math.PI * 1.68, 28),
      accentMaterial,
    );
    upperRing.position.set(0.56, 0.66, -0.12);
    contentGroup.add(upperRing);
    parts.push(upperRing);
    substructures.push(upperRing);
    substructureOffsets.push(new THREE.Vector3(0.2, 0.25, 0));

    // Precision architectural bridge housing connecting operational hubs
    const bridgeCurve = new THREE.CatmullRomCurve3([
      new THREE.Vector3(-0.98, -0.45, -0.22),
      new THREE.Vector3(-0.22, 0.08, -0.24),
      new THREE.Vector3(0.56, 0.66, -0.24),
      new THREE.Vector3(1.12, 0.22, -0.16),
    ]);
    const bridgeRail = new THREE.Mesh(
      new THREE.TubeGeometry(bridgeCurve, 24, 0.036, 8, false),
      materials.satinTitanium,
    );
    contentGroup.add(bridgeRail);
    parts.push(bridgeRail);

    // Smoked-glass calibrated operational perimeter ring + traveling transaction signal
    const txRing = new THREE.Mesh(
      createBeveledRingGeometry(1.12, 1.24, 0.05, 0.15, Math.PI * 1.72, 40),
      materials.smokedGlass,
    );
    txRing.rotation.set(Math.PI / 3.2, 0.2, 0);
    txRing.renderOrder = 6;
    contentGroup.add(txRing);
    parts.push(txRing);
    substructures.push(txRing);
    substructureOffsets.push(new THREE.Vector3(0, 0, 0));

    const txPathCurve = new THREE.CatmullRomCurve3([
      new THREE.Vector3(-0.92, 0.42, 0.24),
      new THREE.Vector3(-0.22, 0.08, 0.26),
      new THREE.Vector3(0.76, -0.34, 0.26),
      new THREE.Vector3(0.56, 0.66, 0.12),
    ], true);
    const txSignalTube = new THREE.Mesh(
      new THREE.TubeGeometry(txPathCurve, 32, 0.016, 6, true),
      materials.accentMint,
    );
    contentGroup.add(txSignalTube);
    const txPulse = new THREE.Mesh(new THREE.OctahedronGeometry(0.068, 0), accentMaterial);
    contentGroup.add(txPulse);

    // Data-driven capped finding markers along workflow intersections
    const markerAnchors: THREE.Vector3[] = [];
    for (let i = 0; i < MAX_FINDING_MARKERS_PER_SCENE; i++) {
      const p = txPathCurve.getPointAt(i / MAX_FINDING_MARKERS_PER_SCENE);
      markerAnchors.push(p.clone().add(new THREE.Vector3(0, 0, 0.12)));
    }
    const findingMarkers = createFindingMarkersMesh(new THREE.BoxGeometry(0.1, 0.1, 0.1));
    updateMarkersForState(findingMarkers, markerAnchors, visualState);
    contentGroup.add(findingMarkers);

    const partialRing = createPartialRing(1.26, visualState.isPartialCoverage);
    contentGroup.add(partialRing);

    const hitProxy = createHitProxy(id, 1.48);
    root.add(hitProxy);

    const cfg = layout[id];
    root.position.set(...cfg.pos);
    root.scale.setScalar(cfg.scale);

    const handle: ThreatNodeHandle = {
      id,
      tier: cfg.tier,
      root,
      contentGroup,
      hitProxy,
      parts,
      substructures,
      substructureOffsets,
      accentMaterial,
      partialRing,
      findingMarkers,
      markerAnchors,
      basePosition: new THREE.Vector3(...cfg.pos),
      baseScale: cfg.scale,
      labelYOffset: cfg.labelYOffset,
      entranceProgress: 0,
      entranceDurationSec: 1.1,
      hasEnteredOverview: false,
      visualState,
      applyVisualState: (summary) => {
        const next = computeThreatVisualState(summary);
        handle.visualState = next;
        accentMaterial.color.setHex(next.accentHex);
        accentMaterial.emissive.setHex(next.accentHex).multiplyScalar(0.55);
        accentMaterial.emissiveIntensity = next.isCalm ? 0.24 : 0.3 + next.intensity * 0.22;
        partialRing.visible = next.isPartialCoverage;
        updateMarkersForState(findingMarkers, markerAnchors, next);
      },
      updateAnimation: (elapsed, entrance, hovered, focusedSubIdx) => {
        const e = easeOutQuint(entrance);
        const speed = (hovered ? 0.48 : 0.22) * (handle.visualState.isCalm ? 0.7 : 1 + handle.visualState.intensity * 0.3);

        // Precision interlock engagement
        mainRotor.rotation.z = elapsed * speed;
        subRotor.rotation.z = -elapsed * speed * 1.4 + 0.22;
        upperRing.rotation.z = -elapsed * speed * 1.85;

        mainRotor.position.x = -0.22 - (1 - e) * 0.55;
        subRotor.position.set(0.76 + (1 - e) * 0.65, -0.34 - (1 - e) * 0.32, 0.1);
        upperRing.position.set(0.56 + (1 - e) * 0.38, 0.66 + (1 - e) * 0.55, -0.12);

        txRing.rotation.z = elapsed * 0.14;
        txRing.scale.setScalar(0.55 + 0.45 * e);

        [mainRotor, subRotor, upperRing].forEach((r, idx) => {
          const boost = focusedSubIdx !== null && focusedSubIdx % 3 === idx ? 1.1 : 1;
          r.scale.setScalar(boost);
        });

        const t = (elapsed * (hovered ? 0.34 : 0.18)) % 1;
        txPathCurve.getPointAt(t, txPulse.position);
      },
    };
    handles.push(handle);
  }

  // =========================================================================
  // 4. SECONDARY — INFRASTRUCTURE THREATS: Branching Digital Circuit Lattice
  // Stepped server rack core, orthogonal/45-deg PCB bus conduits, abstract
  // compute nodes, sequential circuit illumination entrance (0.95s).
  // =========================================================================
  {
    const id: ThreatPerspectiveId = 'infrastructure';
    const visualState = computeThreatVisualState(summaries?.[id]);
    const accentMaterial = createAccentMat(visualState);
    const root = new THREE.Group();
    const contentGroup = new THREE.Group();
    root.add(contentGroup);

    const parts: THREE.Object3D[] = [];
    const substructures: THREE.Object3D[] = [];
    const substructureOffsets: THREE.Vector3[] = [];

    // Stepped server/chassis core (3 stacked beveled compute blades)
    const bladeGroup = new THREE.Group();
    const bladeGeo = createChamferedPolygonGeometry(4, 0.44, 0.1);
    bladeGeo.rotateX(Math.PI / 2);
    bladeGeo.rotateY(Math.PI / 4);
    for (let i = -1; i <= 1; i++) {
      const blade = new THREE.Mesh(bladeGeo, i === 0 ? materials.satinTitanium : materials.darkMetal);
      blade.position.y = i * 0.18;
      bladeGroup.add(blade);
    }
    const coreCap = new THREE.Mesh(new THREE.BoxGeometry(0.54, 0.024, 0.04), accentMaterial);
    coreCap.position.set(0, 0.02, 0.34);
    bladeGroup.add(coreCap);
    contentGroup.add(bladeGroup);
    parts.push(bladeGroup);
    substructures.push(bladeGroup);
    substructureOffsets.push(new THREE.Vector3(0, 0, 0));

    // Branching PCB circuit paths (stepped orthogonal TubeGeometries) + edge compute nodes
    const branchSpecs: { pts: THREE.Vector3[]; accented: boolean }[] = [
      {
        pts: [new THREE.Vector3(0.32, 0.12, 0), new THREE.Vector3(0.72, 0.12, 0), new THREE.Vector3(1.02, 0.48, 0.18)],
        accented: true,
      },
      {
        pts: [new THREE.Vector3(-0.32, 0.12, 0), new THREE.Vector3(-0.74, 0.12, 0), new THREE.Vector3(-1.02, 0.44, -0.22)],
        accented: false,
      },
      {
        pts: [new THREE.Vector3(0.32, -0.14, 0), new THREE.Vector3(0.76, -0.14, 0.2), new THREE.Vector3(0.98, -0.56, 0.24)],
        accented: false,
      },
      {
        pts: [new THREE.Vector3(-0.32, -0.14, 0), new THREE.Vector3(-0.72, -0.14, -0.15), new THREE.Vector3(-0.98, -0.58, 0.2)],
        accented: true,
      },
      {
        pts: [new THREE.Vector3(0, 0.28, 0), new THREE.Vector3(0, 0.72, 0), new THREE.Vector3(0.24, 0.96, -0.22)],
        accented: true,
      },
      {
        pts: [new THREE.Vector3(0, -0.28, 0), new THREE.Vector3(0, -0.72, 0), new THREE.Vector3(-0.22, -0.92, -0.26)],
        accented: false,
      },
    ];
    const nodeGeo = createChamferedPolygonGeometry(6, 0.16, 0.14);
    const branchGroups: THREE.Group[] = [];
    const markerAnchors: THREE.Vector3[] = [];

    branchSpecs.forEach((b, idx) => {
      const bg = new THREE.Group();
      const curve = new THREE.CatmullRomCurve3(b.pts, false, 'catmullrom', 0.15);
      const trace = new THREE.Mesh(
        new THREE.TubeGeometry(curve, 16, 0.026, 6, false),
        b.accented ? accentMaterial : materials.brushedMetal,
      );
      bg.add(trace);

      const endPos = b.pts[b.pts.length - 1];
      const endNode = new THREE.Mesh(nodeGeo, idx % 2 === 0 ? materials.brushedMetal : materials.darkMetal);
      endNode.position.copy(endPos);
      bg.add(endNode);

      contentGroup.add(bg);
      branchGroups.push(bg);
      parts.push(bg);
      substructures.push(bg);
      substructureOffsets.push(endPos.clone().multiplyScalar(0.25));

      markerAnchors.push(endPos.clone().add(new THREE.Vector3(0, 0.16, 0)));
      markerAnchors.push(b.pts[1].clone().add(new THREE.Vector3(0, 0.12, 0.08)));
    });

    const findingMarkers = createFindingMarkersMesh(new THREE.BoxGeometry(0.095, 0.095, 0.095));
    updateMarkersForState(findingMarkers, markerAnchors, visualState);
    contentGroup.add(findingMarkers);

    const partialRing = createPartialRing(1.18, visualState.isPartialCoverage);
    contentGroup.add(partialRing);

    const hitProxy = createHitProxy(id, 1.38);
    root.add(hitProxy);

    const cfg = layout[id];
    root.position.set(...cfg.pos);
    root.scale.setScalar(cfg.scale);

    const handle: ThreatNodeHandle = {
      id,
      tier: cfg.tier,
      root,
      contentGroup,
      hitProxy,
      parts,
      substructures,
      substructureOffsets,
      accentMaterial,
      partialRing,
      findingMarkers,
      markerAnchors,
      basePosition: new THREE.Vector3(...cfg.pos),
      baseScale: cfg.scale,
      labelYOffset: cfg.labelYOffset,
      entranceProgress: 0,
      entranceDurationSec: 0.95,
      hasEnteredOverview: false,
      visualState,
      applyVisualState: (summary) => {
        const next = computeThreatVisualState(summary);
        handle.visualState = next;
        accentMaterial.color.setHex(next.accentHex);
        accentMaterial.emissive.setHex(next.accentHex).multiplyScalar(0.55);
        accentMaterial.emissiveIntensity = next.isCalm ? 0.24 : 0.3 + next.intensity * 0.22;
        partialRing.visible = next.isPartialCoverage;
        updateMarkersForState(findingMarkers, markerAnchors, next);
      },
      updateAnimation: (elapsed, entrance, hovered, focusedSubIdx) => {
        const coreE = easeOutCubic(Math.min(1, entrance / 0.4));
        bladeGroup.scale.setScalar(0.2 + 0.8 * coreE);
        contentGroup.rotation.y = elapsed * (hovered ? 0.38 : 0.16);
        contentGroup.rotation.x = 0.22;

        // Sequential outward circuit branch expansion
        branchGroups.forEach((bg, idx) => {
          const delay = 0.12 + idx * 0.09;
          const localE = easeOutQuint((entrance - delay) / 0.5);
          const subBoost = focusedSubIdx !== null && focusedSubIdx % branchGroups.length === idx ? 1.12 : 1;
          bg.scale.setScalar((0.02 + 0.98 * localE) * subBoost);
        });
      },
    };
    handles.push(handle);
  }

  // =========================================================================
  // 5. SECONDARY — DATA THREATS: Layered Crystalline Data Vault
  // 5 overlapping beveled hexagonal smoked-glass & graphite storage layers,
  // faceted crystalline core vault, vertical containment pillars.
  // Unique entrance (1.0s): Crystalline strata unfold smoothly along vertical
  // axis with counter-rotated architectural fan choreography.
  // =========================================================================
  {
    const id: ThreatPerspectiveId = 'data';
    const visualState = computeThreatVisualState(summaries?.[id]);
    const accentMaterial = createAccentMat(visualState);
    const root = new THREE.Group();
    const contentGroup = new THREE.Group();
    root.add(contentGroup);

    const parts: THREE.Object3D[] = [];
    const substructures: THREE.Object3D[] = [];
    const substructureOffsets: THREE.Vector3[] = [];

    // Central faceted crystalline data vault core
    const vaultCore = new THREE.Mesh(new THREE.OctahedronGeometry(0.42, 1), accentMaterial);
    const vaultCage = new THREE.LineSegments(
      new THREE.EdgesGeometry(new THREE.OctahedronGeometry(0.49, 0)),
      materials.edgeLine,
    );
    vaultCore.add(vaultCage);
    contentGroup.add(vaultCore);
    parts.push(vaultCore);
    substructures.push(vaultCore);
    substructureOffsets.push(new THREE.Vector3(0, 0, 0));

    // 5 beveled hexagonal containment strata (alternating smoked glass & machined dark metal with aperture)
    const layers: { mesh: THREE.Mesh; idx: number; baseY: number }[] = [];
    const layerIndices = [-2, -1, 0, 1, 2];
    layerIndices.forEach((layerIdx) => {
      const isOuter = Math.abs(layerIdx) === 2;
      const isMid = Math.abs(layerIdx) === 1;
      const radius = isOuter ? 0.72 : isMid ? 0.96 : 1.08;
      const hole = layerIdx === 0 ? 0.58 : isMid ? 0.42 : 0;
      const geo = createChamferedPolygonGeometry(6, radius, 0.055, hole);
      geo.rotateX(Math.PI / 2);

      const mat = isMid ? materials.smokedGlass : layerIdx === 0 ? materials.brushedMetal : materials.darkMetal;
      const plate = new THREE.Mesh(geo, mat);
      if (mat === materials.smokedGlass) plate.renderOrder = 6;
      const edge = new THREE.LineSegments(new THREE.EdgesGeometry(geo, 22), materials.edgeLine);
      plate.add(edge);
      const baseY = layerIdx * 0.34;
      plate.position.y = baseY;
      contentGroup.add(plate);
      layers.push({ mesh: plate, idx: layerIdx, baseY });
      parts.push(plate);
      substructures.push(plate);
      substructureOffsets.push(new THREE.Vector3(0, baseY * 0.45, 0));
    });

    // 3 vertical translucent data-bus pillars linking strata
    const pillarGeo = new THREE.CylinderGeometry(0.022, 0.022, 1.38, 8);
    for (let i = 0; i < 3; i++) {
      const a = (i / 3) * Math.PI * 2 + Math.PI / 6;
      const pillar = new THREE.Mesh(pillarGeo, materials.satinTitanium);
      pillar.position.set(Math.cos(a) * 0.64, 0, Math.sin(a) * 0.64);
      contentGroup.add(pillar);
    }

    // Data-driven capped finding markers arrayed on the hexagonal strata vertices
    const markerAnchors: THREE.Vector3[] = [];
    for (let i = 0; i < MAX_FINDING_MARKERS_PER_SCENE; i++) {
      const a = (i / 6) * Math.PI * 2;
      const tier = i < 6 ? 0.36 : -0.36;
      const rad = i < 6 ? 0.94 : 0.86;
      markerAnchors.push(new THREE.Vector3(Math.cos(a) * rad, tier, Math.sin(a) * rad));
    }
    const findingMarkers = createFindingMarkersMesh(new THREE.OctahedronGeometry(0.068, 0));
    updateMarkersForState(findingMarkers, markerAnchors, visualState);
    contentGroup.add(findingMarkers);

    const partialRing = createPartialRing(1.16, visualState.isPartialCoverage);
    contentGroup.add(partialRing);

    const hitProxy = createHitProxy(id, 1.36);
    root.add(hitProxy);

    const cfg = layout[id];
    root.position.set(...cfg.pos);
    root.scale.setScalar(cfg.scale);

    const handle: ThreatNodeHandle = {
      id,
      tier: cfg.tier,
      root,
      contentGroup,
      hitProxy,
      parts,
      substructures,
      substructureOffsets,
      accentMaterial,
      partialRing,
      findingMarkers,
      markerAnchors,
      basePosition: new THREE.Vector3(...cfg.pos),
      baseScale: cfg.scale,
      labelYOffset: cfg.labelYOffset,
      entranceProgress: 0,
      entranceDurationSec: 1.0,
      hasEnteredOverview: false,
      visualState,
      applyVisualState: (summary) => {
        const next = computeThreatVisualState(summary);
        handle.visualState = next;
        accentMaterial.color.setHex(next.accentHex);
        accentMaterial.emissive.setHex(next.accentHex).multiplyScalar(0.55);
        accentMaterial.emissiveIntensity = next.isCalm ? 0.24 : 0.3 + next.intensity * 0.22;
        partialRing.visible = next.isPartialCoverage;
        updateMarkersForState(findingMarkers, markerAnchors, next);
      },
      updateAnimation: (elapsed, entrance, hovered, focusedSubIdx) => {
        const e = easeOutQuint(entrance);
        vaultCore.rotation.y = elapsed * (hovered ? 0.56 : 0.26);
        vaultCore.scale.setScalar(0.35 + 0.65 * e);

        const hoverSpread = hovered ? 1.12 : 1.0;
        layers.forEach((l, i) => {
          // Strata unfold vertically from collapsed stack with gentle counter-rotation
          l.mesh.position.y = l.baseY * (0.18 + 0.82 * e) * hoverSpread;
          l.mesh.rotation.y = elapsed * 0.14 * (l.idx % 2 === 0 ? 1 : -1) + (1 - e) * l.idx * 0.45;
          const subBoost = focusedSubIdx !== null && focusedSubIdx % layers.length === i ? 1.1 : 1;
          l.mesh.scale.setScalar(subBoost);
        });
        findingMarkers.rotation.y = elapsed * 0.14;
      },
    };
    handles.push(handle);
  }

  // =========================================================================
  // 6. SECONDARY — SUPPLY CHAIN THREATS: Modular Dependency Network
  // Central application core pod + interlocking chamfered dependency modules,
  // branching dependency graph conduits, external upstream service nodes.
  // Unique entrance (1.05s): Dependency pods converge into modular graph
  // interlock sequentially as upstream link conduits form.
  // =========================================================================
  {
    const id: ThreatPerspectiveId = 'supply_chain';
    const visualState = computeThreatVisualState(summaries?.[id]);
    const accentMaterial = createAccentMat(visualState);
    const root = new THREE.Group();
    const contentGroup = new THREE.Group();
    root.add(contentGroup);

    const parts: THREE.Object3D[] = [];
    const substructures: THREE.Object3D[] = [];
    const substructureOffsets: THREE.Vector3[] = [];

    // Central application dependency core (beveled hexagonal housing)
    const corePodGeo = createChamferedPolygonGeometry(6, 0.36, 0.34);
    const appCore = new THREE.Mesh(corePodGeo, accentMaterial);
    const coreEdge = new THREE.LineSegments(new THREE.EdgesGeometry(corePodGeo, 20), materials.edgeLine);
    appCore.add(coreEdge);
    contentGroup.add(appCore);
    parts.push(appCore);
    substructures.push(appCore);
    substructureOffsets.push(new THREE.Vector3(0, 0, 0));

    // 6 surrounding beveled dependency modules (direct + transitive tiers)
    const modGeo = createChamferedPolygonGeometry(6, 0.24, 0.22);
    const modSpecs: { pos: [number, number, number]; parentIdx: number; external?: boolean }[] = [
      { pos: [-0.84, 0.38, 0.16], parentIdx: -1 },
      { pos: [0.84, 0.34, -0.14], parentIdx: -1 },
      { pos: [-0.46, -0.68, 0.26], parentIdx: -1 },
      { pos: [0.54, -0.64, -0.22], parentIdx: -1 },
      { pos: [0.04, 0.88, -0.26], parentIdx: 0, external: true },
      { pos: [1.08, -0.18, 0.38], parentIdx: 1, external: true },
    ];
    const modules: { mesh: THREE.Mesh; settled: THREE.Vector3 }[] = [];
    const linksGroup = new THREE.Group();
    const markerAnchors: THREE.Vector3[] = [];

    modSpecs.forEach((spec, idx) => {
      const mat = spec.external ? materials.smokedGlass : idx % 2 === 0 ? materials.brushedMetal : materials.darkMetal;
      const mod = new THREE.Mesh(modGeo, mat);
      if (mat === materials.smokedGlass) mod.renderOrder = 6;
      mod.add(new THREE.LineSegments(new THREE.EdgesGeometry(modGeo, 20), materials.edgeLine));
      mod.position.set(...spec.pos);
      mod.rotation.set(0.25 * idx, 0.4 * idx, 0);
      contentGroup.add(mod);
      modules.push({ mesh: mod, settled: new THREE.Vector3(...spec.pos) });
      parts.push(mod);
      substructures.push(mod);
      substructureOffsets.push(new THREE.Vector3(spec.pos[0] * 0.28, spec.pos[1] * 0.28, 0));

      const origin = spec.parentIdx === -1 ? new THREE.Vector3(0, 0, 0) : new THREE.Vector3(...modSpecs[spec.parentIdx].pos);
      const dest = new THREE.Vector3(...spec.pos);
      const mid = origin.clone().lerp(dest, 0.5);
      mid.z += 0.14;
      const curve = new THREE.CatmullRomCurve3([origin, mid, dest]);
      const link = new THREE.Mesh(new THREE.TubeGeometry(curve, 14, 0.022, 6, false), materials.satinTitanium);
      linksGroup.add(link);

      markerAnchors.push(dest.clone().add(new THREE.Vector3(0, 0.24, 0.12)));
      markerAnchors.push(mid.clone().add(new THREE.Vector3(0, 0.1, 0.08)));
    });
    contentGroup.add(linksGroup);

    const findingMarkers = createFindingMarkersMesh(new THREE.OctahedronGeometry(0.072, 0));
    updateMarkersForState(findingMarkers, markerAnchors, visualState);
    contentGroup.add(findingMarkers);

    const partialRing = createPartialRing(1.2, visualState.isPartialCoverage);
    contentGroup.add(partialRing);

    const hitProxy = createHitProxy(id, 1.42);
    root.add(hitProxy);

    const cfg = layout[id];
    root.position.set(...cfg.pos);
    root.scale.setScalar(cfg.scale);

    const handle: ThreatNodeHandle = {
      id,
      tier: cfg.tier,
      root,
      contentGroup,
      hitProxy,
      parts,
      substructures,
      substructureOffsets,
      accentMaterial,
      partialRing,
      findingMarkers,
      markerAnchors,
      basePosition: new THREE.Vector3(...cfg.pos),
      baseScale: cfg.scale,
      labelYOffset: cfg.labelYOffset,
      entranceProgress: 0,
      entranceDurationSec: 1.05,
      hasEnteredOverview: false,
      visualState,
      applyVisualState: (summary) => {
        const next = computeThreatVisualState(summary);
        handle.visualState = next;
        accentMaterial.color.setHex(next.accentHex);
        accentMaterial.emissive.setHex(next.accentHex).multiplyScalar(0.55);
        accentMaterial.emissiveIntensity = next.isCalm ? 0.24 : 0.3 + next.intensity * 0.22;
        partialRing.visible = next.isPartialCoverage;
        updateMarkersForState(findingMarkers, markerAnchors, next);
      },
      updateAnimation: (elapsed, entrance, hovered, focusedSubIdx) => {
        const e = easeOutCubic(entrance);
        contentGroup.rotation.y = elapsed * (hovered ? 0.38 : 0.18);
        appCore.rotation.z = elapsed * 0.2;
        appCore.scale.setScalar(0.4 + 0.6 * e);

        modules.forEach((m, idx) => {
          const localE = easeOutQuint((entrance - idx * 0.08) / 0.56);
          const factor = 1 + (1 - localE) * 0.88;
          const hoverExpand = hovered ? 1.06 : 1.0;
          const subBoost = focusedSubIdx !== null && focusedSubIdx % modules.length === idx ? 1.15 : 1;
          m.mesh.position.set(
            m.settled.x * factor * hoverExpand,
            m.settled.y * factor * hoverExpand,
            m.settled.z * factor * hoverExpand,
          );
          m.mesh.scale.setScalar((0.35 + 0.65 * localE) * subBoost);
        });

        linksGroup.scale.setScalar(0.05 + 0.95 * easeOutCubic(Math.max(0, (entrance - 0.28) / 0.72)));
      },
    };
    handles.push(handle);
  }

  return handles;
}
