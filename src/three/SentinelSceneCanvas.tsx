import React, { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';
import { createAdaptiveResolution, type VisualQuality } from './adaptiveResolution';
import { motionDelta, motionEase } from './motionTiming';
import { canRenderScene, createPendingResource, createResourceEpoch } from './renderResources';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import type { PerspectiveSummary, ThreatPerspectiveId } from '../../shared/types';
import {
  computeOverviewLayout3D,
  disposeObject3DResources,
  PHASE3_COLORS,
  shouldEmitAnchors,
  type ProjectedThreatAnchor,
  type ShowcaseRect,
} from './sceneLifecycle';
import {
  buildThreatEnvironments,
  createSharedMaterials,
  type ThreatNodeHandle,
} from './threatGeometries';
import { buildHeroContainer, type HeroContainerHandle } from './heroCore';

export interface SceneFrame { left: number; top: number; width: number; height: number }

export type SceneMode = 'home' | 'scanning' | 'transition' | 'overview' | 'classification';
export type { ProjectedThreatAnchor, ShowcaseRect } from './sceneLifecycle';

export interface CameraControlSignal {
  type: 'zoom-in' | 'zoom-out' | 'rotate-left' | 'rotate-right' | 'reset';
  seq: number;
}

interface SentinelSceneCanvasProps {
  sceneMode: SceneMode;
  paused?: boolean;
  visualQuality?: VisualQuality;
  focusedPerspective: ThreatPerspectiveId | null;
  focusedSubcategoryIndex?: number | null;
  hoveredPerspective: ThreatPerspectiveId | null;
  perspectives?: Record<ThreatPerspectiveId, PerspectiveSummary>;
  classificationRect?: ShowcaseRect | null;
  /** Document-space box the canvas is contained in; 'hidden' while that box is not mounted yet. */
  frame?: SceneFrame | 'hidden' | null;
  cameraControl?: CameraControlSignal | null;
  onHoverPerspective?: (id: ThreatPerspectiveId | null) => void;
  onSelectPerspective?: (id: ThreatPerspectiveId) => void;
  onProjectAnchors?: (anchors: ProjectedThreatAnchor[]) => void;
}

// Pre-allocated scratch math objects (zero allocations inside render loop)
const _vec3 = new THREE.Vector3();
const _targetPos = new THREE.Vector3();
const _targetCamPos = new THREE.Vector3();
const _targetLookAt = new THREE.Vector3();
const _currentLookAt = new THREE.Vector3(0, 0, 0);
const _pointerNdc = new THREE.Vector2();
const _raycaster = new THREE.Raycaster();
_raycaster.layers.set(1);

interface WebGLDiagSnapshot {
  gpuRenderer: string;
  isSoftwareGl: boolean;
  fps: number;
  medianFrameMs: number;
  p95FrameMs: number;
  drawCalls: number;
  geometries: number;
  textures: number;
  paused: boolean;
  sceneMode: SceneMode;
  contextLostCount: number;
  framesRecorded: number;
}

function detectWebGLInfo(): { isSoftwareGl: boolean; gpuRenderer: string } {
  try {
    const canvas = document.createElement('canvas');
    const gl = canvas.getContext('webgl2') || canvas.getContext('webgl');
    if (!gl) return { isSoftwareGl: true, gpuRenderer: 'unavailable' };
    const ext = gl.getExtension('WEBGL_debug_renderer_info');
    const param = ext ? ext.UNMASKED_RENDERER_WEBGL : gl.RENDERER;
    const gpu = String(gl.getParameter(param) || 'unknown');
    gl.getExtension('WEBGL_lose_context')?.loseContext();
    return {
      isSoftwareGl: /SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(gpu),
      gpuRenderer: gpu,
    };
  } catch {
    return { isSoftwareGl: true, gpuRenderer: 'unavailable' };
  }
}

function isDevWebGLDiagEnabled(): boolean {
  if (!import.meta.env.DEV) return false;
  try {
    return new URLSearchParams(window.location.search).get('webgl_diag') === '1';
  } catch {
    return false;
  }
}

export const SentinelSceneCanvas: React.FC<SentinelSceneCanvasProps> = ({
  sceneMode,
  paused = false,
  visualQuality = 'balanced',
  focusedPerspective,
  focusedSubcategoryIndex = null,
  hoveredPerspective,
  perspectives,
  classificationRect = null,
  frame = null,
  cameraControl = null,
  onHoverPerspective,
  onSelectPerspective,
  onProjectAnchors,
}) => {
  const mountRef = useRef<HTMLDivElement>(null);
  const qualityRef = useRef(visualQuality);
  qualityRef.current = visualQuality;
  const updateQualityRef = useRef<((value: VisualQuality) => void) | null>(null);
  useEffect(() => { updateQualityRef.current?.(visualQuality); }, [visualQuality]);
  const [webglUnavailable, setWebglUnavailable] = useState(false);
  const [devDiag, setDevDiag] = useState<WebGLDiagSnapshot | null>(null);

  const propsRef = useRef({
    sceneMode,
    paused,
    focusedPerspective,
    focusedSubcategoryIndex,
    hoveredPerspective,
    perspectives,
    classificationRect,
    onHoverPerspective,
    onSelectPerspective,
    onProjectAnchors,
  });
  propsRef.current = {
    sceneMode,
    paused,
    focusedPerspective,
    focusedSubcategoryIndex,
    hoveredPerspective,
    perspectives,
    classificationRect,
    onHoverPerspective,
    onSelectPerspective,
    onProjectAnchors,
  };

  // Interactive camera orbit/zoom state in Classification Detail (refs to avoid re-mounting WebGL)
  const orbitStateRef = useRef({
    targetYaw: 0,
    targetPitch: 0.08,
    currentYaw: 0,
    currentPitch: 0.08,
    targetZoom: 1,
    currentZoom: 1,
    parallaxX: 0,
    parallaxY: 0,
    isDragging: false,
    lastDragX: 0,
    lastDragY: 0,
    spin: 0,
    spinVelocity: 0,
    spinning: false,
  });

  const threatHandlesRef = useRef<ThreatNodeHandle[]>([]);
  const prevModeRef = useRef<SceneMode>(sceneMode);
  const prevFocusedRef = useRef<ThreatPerspectiveId | null>(focusedPerspective);
  const resumeLoopRef = useRef<(() => void) | null>(null);
  const stopLoopRef = useRef<(() => void) | null>(null);
  const requestRenderRef = useRef<(() => void) | null>(null);
  const invalidateProjectionRef = useRef<(() => void) | null>(null);

  // Apply explicit UI camera controls (zoom, rotate, reset)
  useEffect(() => {
    if (!cameraControl) return;
    const orbit = orbitStateRef.current;
    if (cameraControl.type === 'zoom-in') {
      orbit.targetZoom = Math.min(1.42, orbit.targetZoom + 0.16);
    } else if (cameraControl.type === 'zoom-out') {
      orbit.targetZoom = Math.max(0.72, orbit.targetZoom - 0.16);
    } else if (cameraControl.type === 'rotate-left') {
      orbit.targetYaw = Math.max(-1.05, orbit.targetYaw - 0.36);
    } else if (cameraControl.type === 'rotate-right') {
      orbit.targetYaw = Math.min(1.05, orbit.targetYaw + 0.36);
    } else if (cameraControl.type === 'reset') {
      orbit.targetYaw = 0;
      orbit.targetPitch = 0.08;
      orbit.targetZoom = 1;
    }
    requestRenderRef.current?.();
  }, [cameraControl]);

  // Smoothly re-orient orbit when selecting a vulnerability subcategory in Classification view
  useEffect(() => {
    if (sceneMode !== 'classification') return;
    const orbit = orbitStateRef.current;
    if (focusedSubcategoryIndex === null) {
      orbit.targetYaw = 0;
      orbit.targetPitch = 0.08;
      orbit.targetZoom = 1;
    } else {
      // Deterministic gentle focus angle per subcategory so each selection highlights its substructure
      const angleStep = ((focusedSubcategoryIndex % 5) - 2) * 0.28;
      orbit.targetYaw = Math.max(-0.85, Math.min(0.85, angleStep));
      orbit.targetPitch = focusedSubcategoryIndex % 2 === 0 ? 0.16 : -0.06;
      orbit.targetZoom = 1.12;
    }
    requestRenderRef.current?.();
  }, [sceneMode, focusedSubcategoryIndex]);

  // Sync data-driven visual states & trigger unique entrance animations ONLY on screen/classification transitions
  useEffect(() => {
    const handles = threatHandlesRef.current;
    if (handles.length === 0) return;

    if (perspectives) {
      for (const h of handles) {
        h.applyVisualState(perspectives[h.id]);
      }
    }

    const prevMode = prevModeRef.current;
    // Run Overview entrance only when first arriving from home/scanning/transition
    if (
      sceneMode === 'overview' &&
      (prevMode === 'home' || prevMode === 'scanning' || prevMode === 'transition')
    ) {
      for (const h of handles) {
        h.entranceProgress = 0;
        h.hasEnteredOverview = true;
      }
      invalidateProjectionRef.current?.();
    } else if (sceneMode === 'overview' && prevMode !== 'overview') {
      // Returning from classification/finding: keep structures settled, just refresh projections
      invalidateProjectionRef.current?.();
    }

    // Run dedicated entrance animation once when entering/switching Classification perspective
    if (
      sceneMode === 'classification' &&
      focusedPerspective &&
      (focusedPerspective !== prevFocusedRef.current || prevMode !== 'classification')
    ) {
      const target = handles.find((h) => h.id === focusedPerspective);
      if (target) {
        target.entranceProgress = 0;
      }
      orbitStateRef.current.targetYaw = 0;
      orbitStateRef.current.targetPitch = 0.08;
      orbitStateRef.current.targetZoom = 1;
    }

    prevModeRef.current = sceneMode;
    prevFocusedRef.current = focusedPerspective;
    requestRenderRef.current?.();
  }, [sceneMode, focusedPerspective, perspectives]);

  // Resume render loop cleanly when un-pausing (e.g., leaving Screen 04 Finding Detail)
  useEffect(() => {
    if (paused) {
      stopLoopRef.current?.();
    } else {
      resumeLoopRef.current?.();
    }
  }, [paused]);

  // Trigger single re-render on hover/rect updates for reduced-motion users
  useEffect(() => {
    requestRenderRef.current?.();
  }, [hoveredPerspective, classificationRect]);

  useEffect(() => {
    const container = mountRef.current;
    if (!container) return;

    const motionPreference = window.matchMedia('(prefers-reduced-motion: reduce)');
    let reducedMotion = motionPreference.matches;
    const { isSoftwareGl, gpuRenderer } = detectWebGLInfo();
    const diagEnabled = isDevWebGLDiagEnabled();
    const frameTimesMs: number[] = [];
    let contextLostCount = 0;
    let framesRecorded = 0;
    let lastDiagPublishMs = 0;

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({
        antialias: !isSoftwareGl,
        alpha: false,
        powerPreference: 'high-performance',
      });
    } catch {
      setWebglUnavailable(true);
      return;
    }

    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.14;
    const adaptiveResolution = createAdaptiveResolution(window.devicePixelRatio, isSoftwareGl, qualityRef.current);
    renderer.setPixelRatio(adaptiveResolution.ratio);
    renderer.shadowMap.enabled = !isSoftwareGl;
    renderer.shadowMap.type = THREE.PCFSoftShadowMap;

    const initW = container.clientWidth || window.innerWidth;
    const initH = Math.max(1, container.clientHeight || window.innerHeight);
    renderer.setSize(initW, initH);

    container.innerHTML = '';
    container.appendChild(renderer.domElement);
    renderer.domElement.style.display = 'block';
    renderer.domElement.style.width = '100%';
    renderer.domElement.style.height = '100%';

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(PHASE3_COLORS.bg);
    scene.fog = new THREE.FogExp2(PHASE3_COLORS.bg, 0.032);

    // Procedural Studio RoomEnvironment for crisp metallic & smoked-glass reflections
    function createEnvironment() {
      const pmremGenerator = new THREE.PMREMGenerator(renderer);
      const roomEnv = new RoomEnvironment();
      try {
        return pmremGenerator.fromScene(roomEnv, 0.04);
      } finally {
        roomEnv.dispose();
        pmremGenerator.dispose();
      }
    }
    let envRT: THREE.WebGLRenderTarget | null = createEnvironment();
    scene.environment = envRT.texture;

    const camera = new THREE.PerspectiveCamera(42, initW / initH, 0.1, 120);
    const initNarrow = initW < 1024;
    camera.position.set(initNarrow ? 0 : 0.28, 0.55, initNarrow ? 11.4 : 10.1);
    _currentLookAt.set(initNarrow ? 0 : 0.28, initNarrow ? 0.6 : 0.05, 0);
    camera.lookAt(_currentLookAt);

    // Three-Point Studio Lighting Rig (warm key, cool hemisphere fill, restrained mint rim)
    const hemiLight = new THREE.HemisphereLight(0xbcd8ec, 0x0b1015, 0.96);
    scene.add(hemiLight);

    const keyLight = new THREE.DirectionalLight(0xfff2e2, 2.05);
    keyLight.position.set(7.5, 10.5, 8.5);
    scene.add(keyLight);

    const rimLight = new THREE.DirectionalLight(0x69dda5, 0.82);
    rimLight.position.set(-8.5, 4.5, -6.5);
    scene.add(rimLight);

    const fillAccent = new THREE.DirectionalLight(0x83b8ec, 0.45);
    fillAccent.position.set(0, -6, 6);
    scene.add(fillAccent);

    // Subtle spatial reference grid floor plane
    const gridHelper = new THREE.GridHelper(34, 34, 0x223442, 0x131e27);
    gridHelper.position.y = -3.65;
    (gridHelper.material as THREE.Material).transparent = true;
    (gridHelper.material as THREE.Material).opacity = 0.28;
    scene.add(gridHelper);

    const materials = createSharedMaterials(isSoftwareGl);

    // Group A: Hero Application Architecture showcase
    const heroHandle: HeroContainerHandle = buildHeroContainer();
    heroHandle.root.position.set(2.25, 0.1, 0);
    scene.add(heroHandle.root);

    // Group B: Six Composite Procedural Threat Environments
    const overviewGroup = new THREE.Group();
    scene.add(overviewGroup);
    const threatHandles = buildThreatEnvironments(
      materials,
      propsRef.current.perspectives,
      initW / initH,
    );
    threatHandlesRef.current = threatHandles;
    for (const h of threatHandles) {
      overviewGroup.add(h.root);
    }
    const hitProxies = threatHandles.map((h) => h.hitProxy);

    if (!isSoftwareGl) {
      renderer.compile(scene, camera);
    }

    // Context loss is a separate suspension reason from visibility and user preferences.
    let contextReady = true;
    // Three replaces its GL caches on restoration. Release bindings while the
    // old caches still own their listeners; the CPU scene remains reusable.
    const gpuResources = createResourceEpoch(() => {
      scene.traverse(object => {
        if (object instanceof THREE.InstancedMesh) object.dispose();
      });
      disposeObject3DResources(scene, materials.sharedSet);
      materials.dispose();
      scene.environment = null;
      envRT?.dispose();
      envRT = null;
    });
    function isContextReady() {
      return contextReady && !disposed && !renderer.getContext().isContextLost();
    }
    function mayRender() {
      return canRenderScene({ contextReady: isContextReady(), paused: propsRef.current.paused,
        hidden: document.visibilityState === 'hidden', disposed });
    }
    const handleContextLost = (e: Event) => {
      e.preventDefault();
      if (disposed) return;
      contextReady = false;
      contextLostCount += 1;
      orbitStateRef.current.isDragging = false;
      stopLoop();
      setWebglUnavailable(true);
      gpuResources.release();
    };
    const handleContextRestored = () => {
      if (disposed || contextReady || renderer.getContext().isContextLost()) return;
      // Render targets lose their contents with the context; regenerate reflections.
      try {
        gpuResources.reopen();
        envRT = createEnvironment();
        scene.environment = envRT.texture;
        renderer.setPixelRatio(adaptiveResolution.ratio);
        contextReady = true;
        setWebglUnavailable(false);
        handleResize();
        startLoop();
      } catch {
        contextReady = false;
        stopLoop();
        setWebglUnavailable(true);
      }
    };
    renderer.domElement.addEventListener('webglcontextlost', handleContextLost);
    renderer.domElement.addEventListener('webglcontextrestored', handleContextRestored);

    // Pointer interaction (Overview raycasting + Classification bounded orbit/zoom + subtle parallax)
    let lastRaycastMs = 0;
    let pointerDownPos = { x: 0, y: 0 };
    let lastEmittedAnchors: ProjectedThreatAnchor[] = [];

    invalidateProjectionRef.current = () => {
      lastEmittedAnchors = [];
    };

    const isInsideClassificationRect = (clientX: number, clientY: number): boolean => {
      const rect = propsRef.current.classificationRect;
      if (!rect || rect.width < 10 || rect.height < 10) return false;
      return (
        clientX >= rect.left &&
        clientX <= rect.left + rect.width &&
        clientY >= rect.top &&
        clientY <= rect.top + rect.height
      );
    };

    const performRaycast = (clientX: number, clientY: number): ThreatPerspectiveId | null => {
      if (!mayRender() || propsRef.current.sceneMode !== 'overview') return null;
      const rect = renderer.domElement.getBoundingClientRect();
      if (rect.width === 0 || rect.height === 0) return null;
      if (clientX < rect.left || clientX > rect.right || clientY < rect.top || clientY > rect.bottom) return null;
      _pointerNdc.x = ((clientX - rect.left) / rect.width) * 2 - 1;
      _pointerNdc.y = -((clientY - rect.top) / rect.height) * 2 + 1;
      _raycaster.setFromCamera(_pointerNdc, camera);
      const hits = _raycaster.intersectObjects(hitProxies, false);
      if (hits.length > 0) {
        return (hits[0].object.userData.perspectiveId as ThreatPerspectiveId) || null;
      }
      return null;
    };

    const onPointerMove = (e: PointerEvent) => {
      const mode = propsRef.current.sceneMode;
      if (propsRef.current.paused) return;

      const w = Math.max(1, window.innerWidth);
      const h = Math.max(1, window.innerHeight);
      const orbit = orbitStateRef.current;

      // Subtle bounded camera parallax
      orbit.parallaxX = ((e.clientX / w) - 0.5) * 2;
      orbit.parallaxY = ((e.clientY / h) - 0.5) * 2;

      if (mode === 'classification' && orbit.isDragging) {
        const dx = e.clientX - orbit.lastDragX;
        const dy = e.clientY - orbit.lastDragY;
        orbit.lastDragX = e.clientX;
        orbit.lastDragY = e.clientY;
        orbit.targetYaw = Math.max(-1.05, Math.min(1.05, orbit.targetYaw + dx * 0.008));
        orbit.targetPitch = Math.max(-0.55, Math.min(0.55, orbit.targetPitch + dy * 0.006));
        requestRenderRef.current?.();
        return;
      }

      if (mode === 'home' && orbit.spinning) {
        const turn = (e.clientX - orbit.lastDragX) * 0.008;
        orbit.lastDragX = e.clientX;
        orbit.spin += turn;
        orbit.spinVelocity = turn * 60;
        return;
      }

      if (mode !== 'overview') return;
      const now = performance.now();
      if (now - lastRaycastMs < 48) return;
      lastRaycastMs = now;
      const hitId = performRaycast(e.clientX, e.clientY);
      renderer.domElement.style.cursor = hitId ? 'pointer' : 'default';
      if (hitId !== propsRef.current.hoveredPerspective) {
        propsRef.current.onHoverPerspective?.(hitId);
      }
    };

    const onPointerDown = (e: PointerEvent) => {
      if (propsRef.current.paused) return;
      pointerDownPos = { x: e.clientX, y: e.clientY };
      // Mouse only: on touch the same gesture scrolls the page.
      if (propsRef.current.sceneMode === 'home' && e.pointerType === 'mouse' && e.button === 0) {
        const box = renderer.domElement.getBoundingClientRect();
        const target = e.target as Element | null;
        if (e.clientX >= box.left && e.clientX <= box.right && e.clientY >= box.top && e.clientY <= box.bottom
          && !target?.closest?.('header, button, a, input, select, textarea, label, [role="dialog"]')) {
          orbitStateRef.current.spinning = true;
          orbitStateRef.current.spinVelocity = 0;
          orbitStateRef.current.lastDragX = e.clientX;
          e.preventDefault(); // no text selection while dragging
        }
      }
      if (propsRef.current.sceneMode === 'classification' && isInsideClassificationRect(e.clientX, e.clientY)) {
        orbitStateRef.current.isDragging = true;
        orbitStateRef.current.lastDragX = e.clientX;
        orbitStateRef.current.lastDragY = e.clientY;
      }
    };

    const onPointerUp = (e: PointerEvent) => {
      orbitStateRef.current.spinning = false;
      if (orbitStateRef.current.isDragging) {
        orbitStateRef.current.isDragging = false;
      }
      if (propsRef.current.sceneMode !== 'overview' || propsRef.current.paused) return;
      // The canvas can sit under the header or chips; those clicks belong to the control.
      if ((e.target as Element | null)?.closest?.('header, button, a, select, [role="dialog"]')) return;
      const dist = Math.hypot(e.clientX - pointerDownPos.x, e.clientY - pointerDownPos.y);
      if (dist > 8) return;
      const hitId = performRaycast(e.clientX, e.clientY);
      if (hitId) {
        propsRef.current.onSelectPerspective?.(hitId);
      }
    };

    const onWheel = (e: WheelEvent) => {
      if (propsRef.current.sceneMode !== 'classification' || propsRef.current.paused) return;
      if (!isInsideClassificationRect(e.clientX, e.clientY)) return;
      e.preventDefault();
      const orbit = orbitStateRef.current;
      orbit.targetZoom = Math.max(0.72, Math.min(1.42, orbit.targetZoom - e.deltaY * 0.0008));
      requestRenderRef.current?.();
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if (propsRef.current.sceneMode !== 'classification' || propsRef.current.paused) return;
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
      const orbit = orbitStateRef.current;
      if (e.key === 'ArrowLeft') {
        orbit.targetYaw = Math.max(-1.05, orbit.targetYaw - 0.25);
        requestRenderRef.current?.();
      } else if (e.key === 'ArrowRight') {
        orbit.targetYaw = Math.min(1.05, orbit.targetYaw + 0.25);
        requestRenderRef.current?.();
      } else if (e.key === 'r' || e.key === 'R') {
        orbit.targetYaw = 0;
        orbit.targetPitch = 0.08;
        orbit.targetZoom = 1;
        requestRenderRef.current?.();
      }
    };

    window.addEventListener('pointermove', onPointerMove, { passive: true });
    window.addEventListener('pointerdown', onPointerDown);
    window.addEventListener('pointerup', onPointerUp, { passive: true });
    window.addEventListener('wheel', onWheel, { passive: false });
    window.addEventListener('keydown', onKeyDown);

    // ResizeObserver for crisp responsive aspect & layout updates
    const updateLayoutPositions = (w: number, h: number) => {
      const nextLayout = computeOverviewLayout3D(w / Math.max(1, h));
      for (const node of threatHandles) {
        const cfg = nextLayout[node.id];
        node.basePosition.set(...cfg.pos);
        node.baseScale = cfg.scale;
        node.labelYOffset = cfg.labelYOffset;
      }
      lastEmittedAnchors = [];
    };

    const handleResize = () => {
      const w = container.clientWidth || window.innerWidth;
      const h = Math.max(1, container.clientHeight || window.innerHeight);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      if (isContextReady()) renderer.setSize(w, h);
      updateLayoutPositions(w, h);
      if (mayRender()) {
        requestRenderRef.current?.();
      }
    };

    const resizeObserver = new ResizeObserver(() => handleResize());
    resizeObserver.observe(container);
    window.addEventListener('resize', handleResize);

    // Paced render loop (software-WebGL safe via afterDraw fenceSync + hard suspension when paused!)
    let disposed = false;
    let loopActive = false;
    let frameId = 0;
    const pendingSync = createPendingResource<WebGLSync>(sync => {
      const gl = renderer.getContext() as WebGL2RenderingContext;
      if (!gl.isContextLost()) gl.deleteSync(sync);
    });
    let lastTime = performance.now();
    let elapsed = 0;
    let lastProjectionCheckMs = 0;

    function afterDraw(cb: () => void) {
      if (!mayRender() || !loopActive) return;
      const gl = renderer.getContext() as WebGL2RenderingContext;
      if (gl && typeof gl.fenceSync === 'function') {
        const sync = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0);
        pendingSync.replace(sync);
        gl.flush();
        const poll = () => {
          if (!mayRender() || !loopActive) {
            stopLoop();
            return;
          }
          const active = pendingSync.current;
          const status = active ? gl.getSyncParameter(active, gl.SYNC_STATUS) : gl.SIGNALED;
          if (status === gl.UNSIGNALED) {
            frameId = window.setTimeout(poll, 6);
          } else {
            pendingSync.clear();
            frameId = window.setTimeout(cb, 80);
          }
        };
        frameId = window.setTimeout(poll, 6);
      } else {
        frameId = window.setTimeout(cb, 85);
      }
    }

    function stepAndRender(now: number) {
      if (!mayRender()) return;
      const dt = motionDelta(now, lastTime);
      lastTime = now;
      if (!reducedMotion) {
        elapsed += dt;
      }

      const {
        sceneMode: mode,
        focusedPerspective: focused,
        focusedSubcategoryIndex: focusedSubIdx,
        hoveredPerspective: hovered,
        classificationRect: showcaseRect,
        onProjectAnchors: projectCb,
      } = propsRef.current;

      const orbit = orbitStateRef.current;
      const w = Math.max(1, renderer.domElement.clientWidth || window.innerWidth);
      const h = Math.max(1, renderer.domElement.clientHeight || window.innerHeight);

      const isHomeOrScan = mode === 'home' || mode === 'scanning' || mode === 'transition';
      heroHandle.root.visible = isHomeOrScan;
      overviewGroup.visible = !isHomeOrScan;
      gridHelper.visible = mode !== 'classification';

      // Keep the whole model inside narrow frames.
      heroHandle.root.scale.setScalar(Math.min(1, camera.aspect / 0.95));

      if (mode === 'home') {
        // Home renders inside its own framed column, so the model is simply centred.
        heroHandle.root.position.set(0, 0.12, 0);
        _targetCamPos.set(orbit.parallaxX * 0.22, 0.55 - orbit.parallaxY * 0.14, 11.4);
        _targetLookAt.set(0, 0.05, 0);
        if (!orbit.spinning) {
          orbit.spin += orbit.spinVelocity * dt;
          orbit.spinVelocity *= Math.exp(-2.6 * dt);
        }
        heroHandle.root.rotation.y = THREE.MathUtils.damp(heroHandle.root.rotation.y, orbit.spin + orbit.parallaxX * 0.18, 9, dt);
        heroHandle.root.rotation.x = THREE.MathUtils.damp(heroHandle.root.rotation.x, orbit.parallaxY * 0.1, 6, dt);
        heroHandle.update(elapsed, 0, qualityRef.current);
      } else if (mode === 'scanning') {
        heroHandle.root.position.set(0, 0.15, 0);
        _targetCamPos.set(0, 0.45, 7.6);
        _targetLookAt.set(0, 0.1, 0);
        heroHandle.update(elapsed, 0.85, qualityRef.current);
      } else if (mode === 'transition') {
        heroHandle.root.position.set(0, 0.1, 0);
        _targetCamPos.set(0, 0.1, 1.35);
        _targetLookAt.set(0, 0.05, -3.6);
        heroHandle.update(elapsed, 1.85, qualityRef.current);
      } else if (mode === 'overview') {
        const isCompactDesktop = w < 1340;
        const camZ = isCompactDesktop ? 14.8 : 14.2;
        _targetCamPos.set(orbit.parallaxX * 0.26, 0.08 - orbit.parallaxY * 0.16, camZ);
        _targetLookAt.set(0, -0.08, 0);

        for (const node of threatHandles) {
          node.root.visible = true;
          node.entranceProgress = reducedMotion
            ? 1
            : Math.min(1, node.entranceProgress + dt / node.entranceDurationSec);

          const isHov = hovered === node.id;
          const targetScale = node.baseScale * (isHov ? 1.09 : 1.0);
          const s = THREE.MathUtils.damp(node.root.scale.x, targetScale, 8, dt);
          node.root.scale.setScalar(s);
          node.root.position.lerp(node.basePosition, 1 - Math.exp(-7 * dt));

          // Reset classification orbit tilt smoothly back to neutral on Overview
          node.contentGroup.rotation.x = THREE.MathUtils.damp(node.contentGroup.rotation.x, 0, 7, dt);
          node.updateAnimation(elapsed, node.entranceProgress, isHov, null);
        }
      } else if (mode === 'classification') {
        const activeHandle = threatHandles.find((n) => n.id === focused) || threatHandles[0];
        const camZ = 9.0;
        _targetCamPos.set(0, 0, camZ);
        _targetLookAt.set(0, 0, 0);

        // Compute exact 3D world placement centered inside the visual safe area of the ResizeObserver showcase rect
        const vFovRad = THREE.MathUtils.degToRad(camera.fov);
        const visibleHeight = 2 * Math.tan(vFovRad / 2) * camZ;
        const visibleWidth = visibleHeight * (w / h);

        let responsiveScale = 0.88;
        if (showcaseRect && showcaseRect.width > 40 && showcaseRect.height > 40) {
          // Account for top motif header (24px) and bottom camera toolbar (44px) so sculpture sits dead-center
          const safeTop = showcaseRect.top + 24;
          const safeHeight = Math.max(80, showcaseRect.height - 68);
          const cx = showcaseRect.left + showcaseRect.width * 0.5;
          const cy = safeTop + safeHeight * 0.5;
          const ndcX = (cx / w) * 2 - 1;
          const ndcY = 1 - (cy / h) * 2;
          _targetPos.set(ndcX * (visibleWidth * 0.5), ndcY * (visibleHeight * 0.5), 0);

          const availWorldH = visibleHeight * (safeHeight / h);
          const availWorldW = visibleWidth * ((showcaseRect.width - 40) / w);
          const fitDiameter = Math.min(availWorldH, availWorldW) * 0.84;
          responsiveScale = Math.max(0.56, Math.min(0.96, fitDiameter / 2.65));
        } else {
          _targetPos.set(w >= 1024 ? -visibleWidth * 0.28 : 0, w >= 1024 ? 0.55 : 0.9, 0);
        }

        // Smooth bounded orbit + zoom + subtle pointer parallax on the model itself (keeps showcase framing exact!)
        const orbitDamp = reducedMotion ? 1 : 1 - Math.exp(-8 * dt);
        orbit.currentYaw += (orbit.targetYaw - orbit.currentYaw) * orbitDamp;
        orbit.currentPitch += (orbit.targetPitch - orbit.currentPitch) * orbitDamp;
        orbit.currentZoom += (orbit.targetZoom - orbit.currentZoom) * orbitDamp;

        for (const node of threatHandles) {
          const isActive = node.id === activeHandle.id;
          node.root.visible = isActive;
          if (isActive) {
            node.entranceProgress = reducedMotion
              ? 1
              : Math.min(1, node.entranceProgress + dt / node.entranceDurationSec);

            const subOff =
              focusedSubIdx !== null && node.substructureOffsets.length > 0
                ? node.substructureOffsets[focusedSubIdx % node.substructureOffsets.length]
                : null;
            if (subOff) {
              _vec3.copy(_targetPos).addScaledVector(subOff, -0.18);
            } else {
              _vec3.copy(_targetPos);
            }

            // Snap directly into exact showcase center when arriving from another view so sculpture never drifts across frame
            if (reducedMotion || node.root.position.distanceTo(_vec3) > 0.75) {
              node.root.position.copy(_vec3);
              node.root.scale.setScalar(responsiveScale * orbit.currentZoom);
            } else {
              const posDamp = 1 - Math.exp(-14 * dt);
              node.root.position.lerp(_vec3, posDamp);
              const s = THREE.MathUtils.damp(
                node.root.scale.x,
                responsiveScale * orbit.currentZoom,
                10,
                dt,
              );
              node.root.scale.setScalar(s);
            }

            node.updateAnimation(elapsed, node.entranceProgress, true, focusedSubIdx ?? null);
            node.root.rotation.y = orbit.currentYaw + orbit.parallaxX * 0.08;
            node.root.rotation.x = orbit.currentPitch + orbit.parallaxY * 0.05;
          } else {
            node.root.rotation.set(0, 0, 0);
          }
        }
      }

      if (mode !== 'classification') {
        for (const node of threatHandles) {
          node.root.rotation.set(0, 0, 0);
        }
      }

      // Smooth camera movement; reduced-motion users get the settled framing immediately.
      const dampFactor = motionEase(mode === 'classification' ? 9 : 5.8, dt, reducedMotion);
      camera.position.lerp(_targetCamPos, dampFactor);
      _currentLookAt.lerp(_targetLookAt, dampFactor);
      camera.lookAt(_currentLookAt);
      camera.updateMatrixWorld();

      const renderStartMs = diagEnabled ? performance.now() : 0;
      renderer.render(scene, camera);

      if (diagEnabled) {
        const frameDurationMs = Math.max(0.1, performance.now() - renderStartMs);
        framesRecorded += 1;
        frameTimesMs.push(frameDurationMs);
        if (frameTimesMs.length > 120) frameTimesMs.shift();
        if (now - lastDiagPublishMs >= 400 || framesRecorded <= 2) {
          lastDiagPublishMs = now;
          const sorted = [...frameTimesMs].sort((a, b) => a - b);
          const median = sorted[Math.floor(sorted.length / 2)] || 0;
          const p95 = sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))] || 0;
          const avgDt = dt > 0 ? 1 / dt : 0;
          const snapshot: WebGLDiagSnapshot = {
            gpuRenderer,
            isSoftwareGl,
            fps: Math.round(avgDt),
            medianFrameMs: Number(median.toFixed(2)),
            p95FrameMs: Number(p95.toFixed(2)),
            drawCalls: renderer.info.render.calls,
            geometries: renderer.info.memory.geometries,
            textures: renderer.info.memory.textures,
            paused: propsRef.current.paused,
            sceneMode: mode,
            contextLostCount,
            framesRecorded,
          };
          (window as unknown as { __SENTINEL_WEBGL_DIAG__?: WebGLDiagSnapshot }).__SENTINEL_WEBGL_DIAG__ =
            snapshot;
          setDevDiag(snapshot);
        }
      }

      // Epsilon-gated 3D-to-DOM anchor projection (ZERO idle React re-renders!)
      if (mode === 'overview' && projectCb && now - lastProjectionCheckMs > 120) {
        lastProjectionCheckMs = now;
        const projected: ProjectedThreatAnchor[] = threatHandles.map((node) => {
          _vec3.copy(node.root.position);
          _vec3.y -= node.labelYOffset;
          _vec3.project(camera);
          return {
            id: node.id,
            x: Math.round(((_vec3.x + 1) / 2) * w),
            y: Math.round(((-_vec3.y + 1) / 2) * h),
            visible: _vec3.z < 1 && _vec3.z > -1,
          };
        });
        if (shouldEmitAnchors(lastEmittedAnchors, projected, 1.5)) {
          lastEmittedAnchors = projected;
          projectCb(projected);
        }
      }
    }

    function stopLoop() {
      loopActive = false;
      cancelAnimationFrame(frameId);
      clearTimeout(frameId);
      frameId = 0;
      pendingSync.clear();
    }

    function tick() {
      if (!mayRender()) {
        stopLoop();
        return;
      }
      const frameNow = performance.now();
      if (!reducedMotion && !isSoftwareGl) {
        const ratio = adaptiveResolution.observe(frameNow - lastTime);
        if (ratio !== renderer.getPixelRatio()) renderer.setPixelRatio(ratio);
      }
      stepAndRender(frameNow);
      if (reducedMotion) {
        loopActive = false;
        return;
      }
      if (isSoftwareGl) {
        afterDraw(tick);
      } else {
        frameId = requestAnimationFrame(tick);
      }
    }

    function startLoop() {
      if (loopActive || !mayRender()) return;
      loopActive = true;
      adaptiveResolution.resetSamples();
      lastTime = performance.now();
      tick();
    }

    resumeLoopRef.current = startLoop;
    stopLoopRef.current = stopLoop;
    updateQualityRef.current = value => {
      const ratio = adaptiveResolution.setQuality(value);
      if (isContextReady() && ratio !== renderer.getPixelRatio()) renderer.setPixelRatio(ratio);
      renderer.domElement.dataset.visualQuality = value;
      requestRenderRef.current?.();
    };
    renderer.domElement.dataset.visualQuality = qualityRef.current;
    requestRenderRef.current = () => {
      if (!mayRender()) return;
      if (reducedMotion) {
        stepAndRender(performance.now());
      } else if (!loopActive) {
        startLoop();
      }
    };

    const handleVisibility = () => {
      if (document.visibilityState === 'hidden') {
        stopLoop();
      } else if (mayRender()) {
        if (reducedMotion) {
          stepAndRender(performance.now());
        } else {
          startLoop();
        }
      }
    };
    document.addEventListener('visibilitychange', handleVisibility);
    const handleMotionPreference = () => {
      reducedMotion = motionPreference.matches;
      stopLoop();
      if (mayRender()) startLoop();
    };
    motionPreference.addEventListener('change', handleMotionPreference);

    // Kick off initial render & loop
    startLoop();

    return () => {
      disposed = true;
      stopLoop();
      resumeLoopRef.current = null;
      stopLoopRef.current = null;
      updateQualityRef.current = null;
      requestRenderRef.current = null;
      invalidateProjectionRef.current = null;
      threatHandlesRef.current = [];
      resizeObserver.disconnect();
      window.removeEventListener('resize', handleResize);
      document.removeEventListener('visibilitychange', handleVisibility);
      motionPreference.removeEventListener('change', handleMotionPreference);
      window.removeEventListener('pointermove', onPointerMove);
      window.removeEventListener('pointerdown', onPointerDown);
      window.removeEventListener('pointerup', onPointerUp);
      window.removeEventListener('wheel', onWheel);
      window.removeEventListener('keydown', onKeyDown);
      renderer.domElement.removeEventListener('webglcontextlost', handleContextLost);
      renderer.domElement.removeEventListener('webglcontextrestored', handleContextRestored);

      // Release the current generation only if context loss did not release it.
      gpuResources.release();
      renderer.dispose();
      renderer.domElement.remove();
    };
  }, []);

  return (
    <>
      {webglUnavailable && <div
        data-testid="sentinel-3d-fallback"
        aria-hidden="true"
        className="fixed inset-0 z-0 pointer-events-none bg-[#0B0E17]"
        style={{
          backgroundImage:
            'radial-gradient(circle at 68% 45%, rgba(105, 221, 165, 0.09) 0%, rgba(17, 25, 32, 0.45) 38%, rgba(11, 16, 21, 1) 75%)',
        }}
      />}
      <div
        ref={mountRef}
        data-testid="sentinel-3d-canvas"
        data-scene-mode={sceneMode}
        data-webgl-paused={paused ? 'true' : 'false'}
        className={`fixed inset-0 z-0 transition-opacity duration-200 ${
          paused || webglUnavailable || frame === 'hidden' ? 'opacity-0 pointer-events-none' : 'opacity-100'
        } ${frame && frame !== 'hidden' ? 'overflow-hidden rounded-2xl pointer-events-none' : ''}`}
        style={frame && frame !== 'hidden' ? { position: 'absolute', right: 'auto', bottom: 'auto', ...frame } : undefined}
      />
      {import.meta.env.DEV && devDiag && (
        <aside
          data-testid="sentinel-webgl-diag"
          aria-label="Development WebGL diagnostics"
          className="fixed bottom-3 left-3 z-50 rounded-md border border-[#F4F7F6]/15 bg-[#0B0E17]/92 px-3 py-2 font-mono text-[10px] leading-relaxed text-[#AAB6BC] shadow-lg backdrop-blur-sm pointer-events-none"
        >
          <div className="text-[#69DDA5] font-semibold">
            DEV WebGL Diag ({devDiag.isSoftwareGl ? 'Software' : 'Hardware'})
          </div>
          <div>
            FPS: {devDiag.fps} · Med: {devDiag.medianFrameMs}ms · P95: {devDiag.p95FrameMs}ms
          </div>
          <div>
            Calls: {devDiag.drawCalls} · Geo: {devDiag.geometries} · Tex: {devDiag.textures} · Mode: {devDiag.sceneMode}
          </div>
          <div className="max-w-[280px] truncate">GPU: {devDiag.gpuRenderer}</div>
        </aside>
      )}
    </>
  );
};
