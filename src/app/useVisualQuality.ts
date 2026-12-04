import { useEffect, useState } from 'react';
import { parseVisualQuality, type VisualQuality } from '../three/adaptiveResolution';

/** Keep optional display preferences independent of the application coordinator. */
export function useVisualQuality() {
  const [visualQuality, setVisualQuality] = useState<VisualQuality>(() => {
    try { return parseVisualQuality(localStorage.getItem('sentinel-visual-quality')); }
    catch { return 'balanced'; }
  });
  useEffect(() => {
    try { localStorage.setItem('sentinel-visual-quality', visualQuality); } catch { /* optional preference */ }
  }, [visualQuality]);
  return [visualQuality, setVisualQuality] as const;
}
