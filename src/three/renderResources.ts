/** Own a single pending resource, releasing it exactly once when replaced or stopped. */
export function createPendingResource<T>(release: (resource: T) => void) {
  let pending: T | null = null;
  function clear() {
    const resource = pending;
    pending = null;
    if (resource !== null) release(resource);
  }
  return {
    get current() { return pending; },
    replace(resource: T | null) {
      if (pending === resource) return;
      clear();
      pending = resource;
    },
    clear,
  };
}

/** A lost context must not resume because of a visibility or preference event. */
export function canRenderScene(state: { contextReady: boolean; paused: boolean; hidden: boolean; disposed: boolean }): boolean {
  return state.contextReady && !state.paused && !state.hidden && !state.disposed;
}

/** Release a resource generation once, then permit a newly initialized generation. */
export function createResourceEpoch(releaseResources: () => void) {
  let released = false;
  return {
    release() {
      if (released) return;
      released = true;
      releaseResources();
    },
    reopen() { released = false; },
  };
}
