import test from 'node:test';
import assert from 'node:assert/strict';
import { deriveWorkspacePresentation, type WorkspacePresentationInput } from './workspacePresentation';
const base: WorkspacePresentationInput = {routeKind:'home',isScanHydrated:false,hasSelectedFinding:false,hasRecovery:false,isTransitioning:false};
const view = (p: Partial<WorkspacePresentationInput> = {}) => deriveWorkspacePresentation({...base,...p});

test('presentation maps home, progress and transition without suspending the scene', () => {
  assert.deepEqual(view(),{isMissingFinding:false,activeScreen:'home',sceneMode:'home',webglPaused:false});
  assert.equal(view({routeKind:'scanning'}).sceneMode,'scanning');
  const transition=view({routeKind:'overview',isTransitioning:true});
  assert.equal(transition.activeScreen,'scanning');assert.equal(transition.sceneMode,'transition');assert.equal(transition.webglPaused,false);
});
test('presentation waits for hydrated records and distinguishes active and paused views', () => {
  for(const routeKind of ['overview','findings','classification'] as const){
    assert.equal(view({routeKind}).activeScreen,'recovery');
    const ready=view({routeKind,isScanHydrated:true});
    assert.equal(ready.activeScreen,routeKind);assert.equal(ready.webglPaused,routeKind==='findings');
  }
});
test('presentation preserves missing detail and recovery precedence', () => {
  const missing=view({routeKind:'finding',isScanHydrated:true});assert.equal(missing.isMissingFinding,true);assert.equal(missing.activeScreen,'recovery');assert.equal(missing.webglPaused,true);
  const ready=view({routeKind:'finding',isScanHydrated:true,hasSelectedFinding:true});assert.equal(ready.activeScreen,'finding');assert.equal(ready.webglPaused,true);
  assert.equal(view({routeKind:'overview',isScanHydrated:true,hasRecovery:true,isTransitioning:true}).activeScreen,'recovery');
  assert.equal(view({routeKind:'finding',isScanHydrated:true,hasRecovery:true}).isMissingFinding,false);
  const invalid=view({routeKind:'not_found',hasRecovery:true,isTransitioning:true});assert.equal(invalid.activeScreen,'not_found');assert.equal(invalid.webglPaused,true);
});
