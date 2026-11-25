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
