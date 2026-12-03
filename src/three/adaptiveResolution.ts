/** Bounded render-resolution controller; frame interval is a workload proxy, not a GPU timer. */
export type VisualQuality = 'balanced' | 'economy' | 'cinematic';
export function parseVisualQuality(value: unknown): VisualQuality {
  return value === 'economy' || value === 'cinematic' ? value : 'balanced';
}
export function createAdaptiveResolution(deviceRatio: number, software: boolean, quality: VisualQuality = 'cinematic') {
  const device = Math.max(0.75, Math.min(2, Number.isFinite(deviceRatio) ? deviceRatio : 1));
  const limit = (q: VisualQuality) => Math.min(device, q === 'economy' ? 0.75 : software ? 1 : q === 'balanced' ? 1.5 : 2);
  let ceiling = limit(quality);
  const floor = 0.75;
  let ratio = ceiling, sum = 0, count = 0, fastWindows = 0;
  return {
    get ratio() { return ratio; },
    resetSamples() { sum = 0; count = 0; fastWindows = 0; },
    setQuality(next: VisualQuality) {
      ceiling = limit(next);
      ratio = ceiling;
      sum = 0; count = 0; fastWindows = 0;
      return ratio;
    },
    observe(intervalMs: number) {
      if (software || !Number.isFinite(intervalMs) || intervalMs < 4 || intervalMs > 250) return ratio;
      sum += intervalMs; count++;
      if (count < 60) return ratio;
      const average = sum / count; sum = 0; count = 0;
      if (average > 26) { ratio = Math.max(floor, ratio - 0.25); fastWindows = 0; }
      else if (average < 18) {
        if (++fastWindows >= 3) { ratio = Math.min(ceiling, ratio + 0.25); fastWindows = 0; }
      } else { fastWindows = 0; }
      return ratio;
    },
  };
}
