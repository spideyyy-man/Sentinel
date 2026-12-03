import type { ScanResult } from './types';
import { buildDependencySbom } from './dependencySbom';

export interface InventoryComparison {
  previousComponents: number;
  currentComponents: number;
  unchangedPackages: number;
  newlyListedPackages: number;
  noLongerListedPackages: number;
  changedVersionSets: number;
  packagesWithUnknownVersions: number;
  omittedEntries: number;
  reportedParseErrors: number;
  differentEcosystems: boolean;
}

/** Compare only the existing exportable inventory, not installed packages or a dependency graph. */
export function compareDependencyInventories(current: ScanResult, baseline: ScanResult): InventoryComparison | null {
  if (!current.project.dependencyInventories?.length || !baseline.project.dependencyInventories?.length) return null;
  const a = buildDependencySbom(current), b = buildDependencySbom(baseline);
  const group = (bom: ReturnType<typeof buildDependencySbom>) => {
    const packages = new Map<string, Set<string>>();
    for (const c of bom.components) {
      const ecosystem = c.properties.find(p => p.name === 'sentinel:ecosystem')?.value;
      const name = JSON.stringify([ecosystem,c.name]);
      if (!packages.has(name)) packages.set(name,new Set());
      packages.get(name)!.add(c.version ?? '');
    }
    return packages;
  };
  const now = group(a), before = group(b);
  let unchangedPackages=0, newlyListedPackages=0, noLongerListedPackages=0, changedVersionSets=0, packagesWithUnknownVersions=0;
  for (const [name, versions] of now) {
    if (versions.has('')) packagesWithUnknownVersions++;
    const prev = before.get(name);
    if (!prev) newlyListedPackages++;
    else if (prev.size === versions.size && [...versions].every(v => prev.has(v))) unchangedPackages++;
    else changedVersionSets++;
  }
  for (const name of before.keys()) if (!now.has(name)) noLongerListedPackages++;
  const omitted = (bom: ReturnType<typeof buildDependencySbom>) => Number(bom.metadata.properties.find(p => p.name === 'sentinel:omittedEntries')?.value ?? 0);
  const ecosystems = (scan: ScanResult) => [...new Set(scan.project.dependencyInventories?.map(r => r.ecosystem.toLowerCase()))].sort().join(',');
  const parseErrors = (scan: ScanResult) => (scan.project.dependencyInventories ?? []).reduce((n,r) => n+(r.parseErrors?.length ?? 0),0);
  return {previousComponents:b.components.length,currentComponents:a.components.length,unchangedPackages,newlyListedPackages,noLongerListedPackages,changedVersionSets,packagesWithUnknownVersions,omittedEntries:omitted(a)+omitted(b),reportedParseErrors:parseErrors(current)+parseErrors(baseline),differentEcosystems:ecosystems(current)!==ecosystems(baseline)};
}
