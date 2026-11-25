import * as THREE from 'three';
import { PHASE3_COLORS } from './sceneLifecycle';

export interface SharedMaterials {
  darkMetal: THREE.MeshStandardMaterial;
  brushedMetal: THREE.MeshStandardMaterial;
  satinTitanium: THREE.MeshStandardMaterial;
  smokedGlass: THREE.MeshPhysicalMaterial;
  smokedGlassSoft: THREE.MeshPhysicalMaterial;
  accentMint: THREE.MeshStandardMaterial;
  accentRed: THREE.MeshStandardMaterial;
  accentAmber: THREE.MeshStandardMaterial;
  accentBlue: THREE.MeshStandardMaterial;
  edgeLine: THREE.LineBasicMaterial;
  edgeLineAccent: THREE.LineBasicMaterial;
  proxyMat: THREE.MeshBasicMaterial;
  sharedSet: ReadonlySet<THREE.Material>;
  brushedTexture: THREE.CanvasTexture | null;
  dispose: () => void;
}

/**
 * Generates a lightweight procedural brushed-metal micro-grain CanvasTexture
 * used as bumpMap/roughnessMap for subtle architectural metal realism without external image fetches.
 */
function createBrushedMetalTexture(): THREE.CanvasTexture | null {
  if (typeof document === 'undefined') return null;
  const size = 128;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d');
  if (!ctx) return null;

  ctx.fillStyle = '#808080';
  ctx.fillRect(0, 0, size, size);

  // Deterministic pseudo-random horizontal brushed streaks
  let seed = 1337;
  const rand = () => {
    seed = (seed * 16807) % 2147483647;
    return (seed - 1) / 2147483646;
  };

  for (let y = 0; y < size; y++) {
    const shade = Math.floor(110 + rand() * 44);
    ctx.fillStyle = `rgb(${shade},${shade},${shade})`;
    ctx.fillRect(0, y, size, 1);

    if (rand() > 0.6) {
      const streakShade = Math.floor(145 + rand() * 38);
      ctx.fillStyle = `rgba(${streakShade},${streakShade},${streakShade},0.35)`;
      const startX = Math.floor(rand() * size);
      const len = 24 + Math.floor(rand() * 72);
      ctx.fillRect(startX, y, len, 1);
    }
  }

  const texture = new THREE.CanvasTexture(canvas);
  texture.wrapS = THREE.RepeatWrapping;
  texture.wrapT = THREE.RepeatWrapping;
  texture.repeat.set(2, 2);
  texture.needsUpdate = true;
  return texture;
}

export function createSharedMaterials(isSoftwareGl: boolean): SharedMaterials {
  const brushedTexture = createBrushedMetalTexture();

  const darkMetal = new THREE.MeshStandardMaterial({
    color: PHASE3_COLORS.metalDark,
    metalness: 0.72,
    roughness: 0.48,
    bumpMap: brushedTexture,
    bumpScale: 0.008,
    envMapIntensity: 1.05,
  });

  const brushedMetal = new THREE.MeshStandardMaterial({
    color: PHASE3_COLORS.metalMid,
    metalness: 0.86,
    roughness: 0.26,
    bumpMap: brushedTexture,
    bumpScale: 0.012,
    envMapIntensity: 1.25,
  });

  const satinTitanium = new THREE.MeshStandardMaterial({
    color: PHASE3_COLORS.metalLight,
    metalness: 0.82,
    roughness: 0.2,
    bumpMap: brushedTexture,
    bumpScale: 0.006,
    envMapIntensity: 1.35,
  });

  const smokedGlass = new THREE.MeshPhysicalMaterial({
    color: PHASE3_COLORS.glassTint,
    metalness: 0.06,
    roughness: 0.14,
    transparent: true,
    opacity: isSoftwareGl ? 0.28 : 0.34,
    transmission: isSoftwareGl ? 0 : 0.48,
    ior: 1.48,
    thickness: 0.35,
    clearcoat: 0.85,
    clearcoatRoughness: 0.12,
    depthWrite: false,
    envMapIntensity: 1.3,
  });

  const smokedGlassSoft = new THREE.MeshPhysicalMaterial({
    color: 0x6f94a8,
    metalness: 0.08,
    roughness: 0.22,
    transparent: true,
    opacity: isSoftwareGl ? 0.2 : 0.24,
    transmission: 0,
    clearcoat: 0.6,
    depthWrite: false,
    side: THREE.DoubleSide,
    envMapIntensity: 1.15,
  });

  const accentMint = new THREE.MeshStandardMaterial({
    color: PHASE3_COLORS.mint,
    emissive: new THREE.Color(0x16805c),
    emissiveIntensity: 0.34,
    metalness: 0.44,
    roughness: 0.28,
  });

  const accentRed = new THREE.MeshStandardMaterial({
    color: PHASE3_COLORS.red,
    emissive: new THREE.Color(0x8e1e28),
    emissiveIntensity: 0.36,
    metalness: 0.42,
    roughness: 0.3,
  });

  const accentAmber = new THREE.MeshStandardMaterial({
    color: PHASE3_COLORS.amber,
    emissive: new THREE.Color(0x8a5b14),
    emissiveIntensity: 0.32,
    metalness: 0.46,
    roughness: 0.28,
  });

  const accentBlue = new THREE.MeshStandardMaterial({
    color: PHASE3_COLORS.blue,
    emissive: new THREE.Color(0x21558c),
    emissiveIntensity: 0.32,
    metalness: 0.44,
    roughness: 0.28,
  });

  const edgeLine = new THREE.LineBasicMaterial({
    color: 0x4c6b7c,
    transparent: true,
    opacity: 0.48,
  });

  const edgeLineAccent = new THREE.LineBasicMaterial({
    color: PHASE3_COLORS.mint,
    transparent: true,
    opacity: 0.38,
  });

  const proxyMat = new THREE.MeshBasicMaterial({
    visible: false,
  });

  const allMaterials: THREE.Material[] = [
    darkMetal,
    brushedMetal,
    satinTitanium,
    smokedGlass,
    smokedGlassSoft,
    accentMint,
    accentRed,
    accentAmber,
    accentBlue,
    edgeLine,
    edgeLineAccent,
    proxyMat,
  ];
  const sharedSet = new Set<THREE.Material>(allMaterials);

  return {
    darkMetal,
    brushedMetal,
    satinTitanium,
    smokedGlass,
    smokedGlassSoft,
    accentMint,
    accentRed,
    accentAmber,
    accentBlue,
    edgeLine,
    edgeLineAccent,
    proxyMat,
    sharedSet,
    brushedTexture,
    dispose: () => {
      for (const m of allMaterials) {
        m.dispose();
      }
      brushedTexture?.dispose();
    },
  };
}
