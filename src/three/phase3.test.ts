import test from 'node:test';
import assert from 'node:assert/strict';
import type { PerspectiveSummary } from '../../shared/types';
import {
  clampContextualPanelPosition,
  computeOverviewLayout3D,
  computeThreatVisualState,
  disposeObject3DResources,
  MAX_FINDING_MARKERS_PER_SCENE,
  PHASE3_COLORS,
  shouldEmitAnchors,
  shouldSuspendWebGL,
  type ProjectedThreatAnchor,
} from './sceneLifecycle';

function makeSummary(overrides: Partial<PerspectiveSummary> = {}): PerspectiveSummary {
  return {
    id: 'hacker',
    uniqueFindingCount: 0,
    severityCounts: { Critical: 0, High: 0, Medium: 0, Low: 0, Informational: 0 },
    verificationCounts: { Confirmed: 0, 'Strong Evidence': 0, 'Needs Review': 0, 'Not Tested': 0 },
    coverageStatus: 'Evaluated',
    coverageDetail: 'Evaluated within V1 static scope.',
    subcategoryCounts: {},
    ...overrides,
  };
}

test('computeThreatVisualState maps critical/high findings with capped real markers', () => {
  const highVolume = makeSummary({
    uniqueFindingCount: 18,
    severityCounts: { Critical: 4, High: 6, Medium: 5, Low: 3, Informational: 0 },
    subcategoryCounts: { H1: 4, H2: 6, H4: 8 },
  });
  const state = computeThreatVisualState(highVolume);

  assert.equal(state.status, 'critical');
  assert.equal(state.accentHex, PHASE3_COLORS.red);
  assert.equal(state.isCalm, false);
  assert.equal(state.activeMarkerCount, MAX_FINDING_MARKERS_PER_SCENE);
  assert.equal(state.markerSeverities.length, MAX_FINDING_MARKERS_PER_SCENE);
  assert.ok(state.markerSeverities.includes('Critical'));
  assert.equal(state.activeSubcategoryCount, 3);
  assert.ok(state.intensity > 0.8 && state.intensity <= 1);
});

test('computeThreatVisualState handles empty calm and empty partial classifications without fabricating markers', () => {
  const calm = computeThreatVisualState(makeSummary({ coverageStatus: 'Evaluated' }));
  assert.equal(calm.status, 'calm');
  assert.equal(calm.isCalm, true);
  assert.equal(calm.isPartialCoverage, false);
  assert.equal(calm.activeMarkerCount, 0);
  assert.equal(calm.markerSeverities.length, 0);
  assert.equal(calm.accentHex, PHASE3_COLORS.mint);

  const partialEmpty = computeThreatVisualState(
    makeSummary({ id: 'infrastructure', coverageStatus: 'Partial (V1 Scope)' }),
  );
  assert.equal(partialEmpty.status, 'partial_empty');
  assert.equal(partialEmpty.isCalm, true);
  assert.equal(partialEmpty.isPartialCoverage, true);
  assert.equal(partialEmpty.activeMarkerCount, 0);
  assert.equal(partialEmpty.secondaryHex, PHASE3_COLORS.amber);
});

test('shouldSuspendWebGL pauses hidden WebGL on Screen 04 and hidden tabs, resumes on active 3D screens', () => {
  assert.equal(shouldSuspendWebGL('finding', false), true);
  assert.equal(shouldSuspendWebGL('overview', true), true);
  assert.equal(shouldSuspendWebGL('classification', true), true);

  assert.equal(shouldSuspendWebGL('home', false), false);
  assert.equal(shouldSuspendWebGL('scanning', false), false);
  assert.equal(shouldSuspendWebGL('overview', false), false);
  assert.equal(shouldSuspendWebGL('classification', false), false);
});

test('shouldEmitAnchors eliminates idle React re-render storms via epsilon threshold', () => {
  const base: ProjectedThreatAnchor[] = [
    { id: 'user', x: 280, y: 240, visible: true },
    { id: 'hacker', x: 520, y: 410, visible: true },
  ];
  const jittered: ProjectedThreatAnchor[] = [
    { id: 'user', x: 280.8, y: 240.6, visible: true },
    { id: 'hacker', x: 519.4, y: 410.5, visible: true },
  ];
  const moved: ProjectedThreatAnchor[] = [
    { id: 'user', x: 286, y: 240, visible: true },
    { id: 'hacker', x: 520, y: 410, visible: true },
  ];
  const hiddenChange: ProjectedThreatAnchor[] = [
    { id: 'user', x: 280, y: 240, visible: false },
    { id: 'hacker', x: 520, y: 410, visible: true },
  ];

  assert.equal(shouldEmitAnchors([], base, 1.5), true);
  assert.equal(shouldEmitAnchors(base, jittered, 1.5), false);
  assert.equal(shouldEmitAnchors(base, moved, 1.5), true);
  assert.equal(shouldEmitAnchors(base, hiddenChange, 1.5), true);
});

test('disposeObject3DResources disposes unique geometries/materials/textures without double-disposing shared materials', () => {
  let sharedMatCalls = 0;
  let uniqueMatCalls = 0;
  let texCalls = 0;
  let geoACalls = 0;
  let geoBCalls = 0;

  const sharedMat = { dispose: () => { sharedMatCalls += 1; } };
  const tex = { dispose: () => { texCalls += 1; } };
  const uniqueMat = {
    bumpMap: tex,
    roughnessMap: tex, // Same texture referenced twice should only dispose once
    dispose: () => { uniqueMatCalls += 1; },
  };
  const geoA = { dispose: () => { geoACalls += 1; } };
  const geoB = { dispose: () => { geoBCalls += 1; } };

  const fakeNodes = [
    { geometry: geoA, material: sharedMat },
    { geometry: geoA, material: [sharedMat, uniqueMat] }, // Duplicate geoA + sharedMat
    { geometry: geoB, material: uniqueMat }, // Duplicate uniqueMat
  ];

  const fakeRoot = {
    traverse: (cb: (obj: any) => void) => {
      for (const n of fakeNodes) cb(n);
    },
  };

  const report = disposeObject3DResources(fakeRoot, new Set([sharedMat]));
  assert.equal(sharedMatCalls, 0);
  assert.equal(uniqueMatCalls, 1);
  assert.equal(texCalls, 1);
  assert.equal(geoACalls, 1);
  assert.equal(geoBCalls, 1);
  assert.equal(report.geometriesDisposed, 2);
  assert.equal(report.materialsDisposed, 1);
  assert.equal(report.texturesDisposed, 1);
  assert.equal(report.skippedSharedMaterials, 1);
});

test('computeOverviewLayout3D keeps primary larger than secondary and separates Left/Right wings across viewports', () => {
  for (const aspect of [1440 / 900, 1366 / 768, 1280 / 720]) {
    const layout = computeOverviewLayout3D(aspect);
    assert.ok(layout.user.pos[0] < 0 && layout.hacker.pos[0] < 0 && layout.infrastructure.pos[0] < 0);
    assert.ok(layout.business.pos[0] > 0 && layout.data.pos[0] > 0 && layout.supply_chain.pos[0] > 0);
    assert.ok(layout.user.scale > layout.infrastructure.scale);
    assert.ok(layout.hacker.scale > layout.data.scale);
    assert.ok(layout.business.scale > layout.supply_chain.scale);
  }
});

test('clampContextualPanelPosition keeps hover panels strictly inside viewport safe bounds', () => {
  const leftAnchorBox = clampContextualPanelPosition(
    { x: 210, y: 260 },
    { width: 288, height: 196 },
    { width: 1280, height: 720 },
    { top: 152, bottom: 96, horizontal: 20 },
  );
  assert.equal(leftAnchorBox.placement, 'right');
  assert.ok(leftAnchorBox.left >= 20);
  assert.ok(leftAnchorBox.left + 288 <= 1280 - 20);
  assert.ok(leftAnchorBox.top >= 152);
  assert.ok(leftAnchorBox.top + 196 <= 720 - 96);

  const rightEdgeBox = clampContextualPanelPosition(
    { x: 1180, y: 690 },
    { width: 288, height: 196 },
    { width: 1280, height: 720 },
    { top: 152, bottom: 96, horizontal: 20 },
  );
  assert.equal(rightEdgeBox.placement, 'left');
  assert.ok(rightEdgeBox.left >= 20);
  assert.ok(rightEdgeBox.left + 288 <= 1280 - 20);
  assert.ok(rightEdgeBox.top + 196 <= 720 - 96);
});

test('pending render resource is released once on replacement or repeated stop', async () => {
  const {createPendingResource}=await import('./renderResources');
  const released:number[]=[];
  const slot=createPendingResource<number>(value=>released.push(value));
  slot.replace(1);slot.replace(1);
  assert.deepEqual(released,[]);
  slot.replace(2);
  assert.deepEqual(released,[1]);
  slot.clear();slot.clear();
  assert.equal(slot.current,null);
  assert.deepEqual(released,[1,2]);
});
test('pending render resource handles absent fences and supports restart',async()=>{
  const {createPendingResource}=await import('./renderResources');
  const released:object[]=[];
  const slot=createPendingResource<object>(value=>released.push(value));
  slot.replace(null);slot.clear();
  assert.equal(released.length,0);
  const a={},b={};
  slot.replace(a);slot.clear();slot.replace(b);slot.replace(null);slot.clear();
  assert.deepEqual(released,[a,b]);
});

test('cinematic studio stage uses bounded geometry and finite animation', async()=>{
  const {buildCinematicStage}=await import('./cinematicStage');
  const {createSharedMaterials}=await import('./threatMaterials');
  const materials=createSharedMaterials(true);
  const stage=buildCinematicStage(materials);
  try{
    const objects: any[]=[];
    stage.root.traverse(obj=>objects.push(obj));
    assert.ok(objects.length<12);
    const ticks=objects.find(o=>o.isInstancedMesh);
    assert.equal(ticks.count,48);
    const dust=objects.find(o=>o.isPoints);
    assert.equal(dust.geometry.getAttribute('position').count,72);
    for(const [t,intensity] of [[0,0],[4,1],[30,8],[NaN,NaN]]){
      stage.update(t,intensity);
      for(const o of objects){
        assert.ok(o.position.toArray().every(Number.isFinite));
        assert.ok([o.rotation.x,o.rotation.y,o.rotation.z].every(Number.isFinite));
      }
    }
    const report=disposeObject3DResources(stage.root,materials.sharedSet);
    assert.equal(report.geometriesDisposed,5);
    assert.equal(report.materialsDisposed,2);
  }finally{materials.dispose()}
});

test('visual quality selection respects resolution caps and resets adaptive samples',async()=>{
  const {createAdaptiveResolution,parseVisualQuality}=await import('./adaptiveResolution');
  assert.equal(parseVisualQuality('invalid'),'balanced');
  const hardware=createAdaptiveResolution(3,false,'balanced');
  assert.equal(hardware.ratio,1.5);
  assert.equal(hardware.setQuality('economy'),0.75);
  for(let i=0;i<360;i++)hardware.observe(12);
  assert.equal(hardware.ratio,0.75);
  assert.equal(hardware.setQuality('cinematic'),2);
  const software=createAdaptiveResolution(3,true,'cinematic');
  assert.equal(software.ratio,1);
  assert.equal(software.setQuality('economy'),0.75);
  assert.equal(software.setQuality('balanced'),1);
});

test('motion timing is bounded, frame-rate independent, and honors reduced motion',async()=>{
  const {motionDelta,motionEase}=await import('./motionTiming');
  assert.equal(motionDelta(5000,0),0.12);
  assert.equal(motionDelta(0,100),0);
  assert.equal(motionDelta(NaN,0),0);
  assert.equal(motionEase(6,0,true),1);
  const a=motionEase(6,0.016), b=motionEase(6,0.032);
  assert.ok(Math.abs((1-a)*(1-a)-(1-b))<1e-10);
});
test('hero motion phase stays continuous when animation speed changes',async()=>{
  const {createMotionPhase}=await import('./motionTiming');
  const motion=createMotionPhase();
  motion.update(0,0);
  let t=0;
  for(let i=0;i<120;i++){t+=0.016;motion.update(t,0)}
  const before=motion.update(t,0);
  const after=motion.update(t+0.016,1.85);
  assert.ok(after>before&&after-before<0.1);
  assert.equal(motion.update(t+0.016,0),after);
  assert.equal(motion.update(NaN,0),after);
});

test('studio detail has bounded geometry, quality tiers and shared-resource cleanup',async()=>{
  const {buildStudioDetail}=await import('./studioDetail');
  const {createSharedMaterials}=await import('./threatMaterials');
  const materials=createSharedMaterials(true);
  const detail=buildStudioDetail(materials);
  try{
    assert.equal(detail.root.children.length,5);
    const instances=detail.root.children.slice(0,3) as any[];
    assert.deepEqual(instances.map(m=>m.count),[48,16,24]);
    for(const mode of ['economy','balanced','cinematic'] as const){
      detail.update(4,1,mode);
      assert.equal(detail.root.children[0].visible,mode!=='economy');
      assert.equal(detail.root.children[3].visible,mode!=='economy');
      assert.equal(detail.root.children[4].visible,mode==='cinematic');
    }
    detail.update(NaN,NaN,'cinematic');
    const report=disposeObject3DResources(detail.root,materials.sharedSet);
    assert.equal(report.geometriesDisposed,5);
    assert.equal(report.materialsDisposed,2);
  }finally{materials.dispose()}
});

test('scene availability requires a restored context even after pause and visibility change', async () => {
  const { canRenderScene } = await import('./renderResources');
  for (const contextReady of [false, true]) {
    for (const paused of [false, true]) {
      for (const hidden of [false, true]) {
        for (const disposed of [false, true]) {
          assert.equal(canRenderScene({contextReady, paused, hidden, disposed}),
            contextReady && !paused && !hidden && !disposed);
        }
      }
    }
  }
});

test('resource epochs release once per context generation and tolerate duplicate cleanup', async () => {
  const {createResourceEpoch}=await import('./renderResources');
  let releases=0;
  const epoch=createResourceEpoch(()=>{releases++});
  for(let i=0;i<6;i++){
    epoch.release();
    epoch.release();
    assert.equal(releases,i+1);
    epoch.reopen();
  }
  epoch.release();
  epoch.release();
  assert.equal(releases,7);
});
