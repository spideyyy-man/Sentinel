import type { ActiveScreen } from '../components/TopBar';
import type { SceneMode } from '../three/SentinelSceneCanvas';
import { shouldSuspendWebGL } from '../three/sceneLifecycle';
import type { SentinelRoute } from '../utils/router';

export interface WorkspacePresentationInput {
  routeKind: SentinelRoute['kind'];
  isScanHydrated: boolean;
  hasSelectedFinding: boolean;
  hasRecovery: boolean;
  isTransitioning: boolean;
}

/** Pure view selection. This does not fetch data or grant access to records. */
export function deriveWorkspacePresentation({ routeKind, isScanHydrated, hasSelectedFinding, hasRecovery, isTransitioning }: WorkspacePresentationInput) {
  const isMissingFinding =
    routeKind === 'finding' && isScanHydrated && !hasSelectedFinding && !hasRecovery;

  let activeScreen: ActiveScreen;
  if (routeKind === 'not_found') {
    activeScreen = 'not_found';
  } else if (hasRecovery || isMissingFinding) {
    activeScreen = 'recovery';
  } else if (routeKind === 'home') {
    activeScreen = 'home';
  } else if (routeKind === 'scanning' || isTransitioning) {
    activeScreen = 'scanning';
  } else if (routeKind === 'overview') {
    activeScreen = isScanHydrated ? 'overview' : 'recovery';
  } else if (routeKind === 'findings') {
    activeScreen = isScanHydrated ? 'findings' : 'recovery';
  } else if (routeKind === 'classification') {
    activeScreen = isScanHydrated ? 'classification' : 'recovery';
  } else {
    activeScreen = isScanHydrated && hasSelectedFinding ? 'finding' : 'recovery';
  }

  const sceneMode: SceneMode =
    activeScreen === 'home'
      ? 'home'
      : activeScreen === 'scanning'
        ? isTransitioning
          ? 'transition'
          : 'scanning'
        : activeScreen === 'overview'
          ? 'overview'
          : 'classification';

  const webglPaused =
    activeScreen === 'not_found' ||
    activeScreen === 'recovery' ||
    shouldSuspendWebGL(activeScreen, false);
  return { isMissingFinding, activeScreen, sceneMode, webglPaused };
}
