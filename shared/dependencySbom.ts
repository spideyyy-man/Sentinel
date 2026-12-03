import type { ScanResult } from './types';
import { maskReportSecrets } from './reportBuilder';

/** Manifest-derived inventory, not a verified installed dependency graph. */
export function buildDependencySbom(scan: ScanResult) {
  const inventories = scan.project.dependencyInventories ?? [];
  const components = new Map<string, {
    type: 'library'; name: string; version?: string; group?: string; 'bom-ref': string;
    properties: {name:string;value:string}[];
  }>();
  let omitted = 0;
  for (const inventory of inventories) {
    for (const entry of inventory.entries) {
      const ecosystem = entry.ecosystem.toLowerCase();
      const name = entry.packageName;
      if (!['npm','pypi'].includes(ecosystem) || !/^(?:@[a-zA-Z0-9._-]+\/)?[a-zA-Z0-9][a-zA-Z0-9._-]{0,213}$/.test(name) || maskReportSecrets(name) !== name) { omitted++; continue; }
      const raw = entry.resolvedVersion;
      const version = raw && !entry.isUnresolvedConstraint && /^[0-9][a-zA-Z0-9.+!_-]{0,99}$/.test(raw) && maskReportSecrets(raw) === raw ? raw : undefined;
      const key = JSON.stringify([ecosystem,name,version ?? '']);
      if (components.has(key)) continue;
      components.set(key,{type:'library',name,...(version ? {version} : {}),'bom-ref':'component-'+(components.size+1),
        properties:[{name:'sentinel:ecosystem',value:ecosystem},{name:'sentinel:versionStatus',value:version?'reported-resolved':'unresolved'}]});
    }
  }
  return {
    bomFormat:'CycloneDX',specVersion:'1.6',version:1,
    metadata:{properties:[{name:'sentinel:inventoryScope',value:'Manifest-derived inventory; dependency graph and installation not verified.'},{name:'sentinel:scanStatus',value:scan.status},{name:'sentinel:omittedEntries',value:String(omitted)},{name:'sentinel:inventoryReports',value:String(inventories.length)}]},
    components:[...components.values()],compositions:[{aggregate:'incomplete'}],
  };
}
