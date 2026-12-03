import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import type { Finding, ScanResult } from '../../shared/types';
import { compareScanFindings, parseReviewState, REVIEW_REASON } from '../../shared/findingReview';
import { buildSarifReport } from '../../shared/sarifReport';
import { buildDependencySbom } from '../../shared/dependencySbom';
import { compareDependencyInventories } from '../../shared/inventoryComparison';
import type { DependencyInventoryEntry, DependencyInventoryReport } from '../../shared/types';
import { SqliteScanRepository } from '../../server/storage/scanRepository';

const finding = (fingerprint: string, file = 'src/config.ts') => ({
  id: 'F-0001', fingerprint, ruleId:'CONFIG-REVIEW', primaryFile:file, primaryLine:2, severity:'High',
  confidence:'High', verificationStatus:'Strong Evidence', perspectives:[], evidence:[{snippet:'SYNTHETIC_PRIVATE_CONTENT'}],
  description:'SYNTHETIC_PRIVATE_CONTENT',
}) as unknown as Finding;
function fixture(scanId:string, fs:Finding[], status:ScanResult['status']='partial'):ScanResult {
  const now = new Date().toISOString();
  return {scanId,createdAt:now,completedAt:now,durationMs:0,status,mode:'fullstack',project:{projectName:'review-test',sourceType:'folder'},findings:fs,
    stages:[],coverage:{},engines:[],perspectives:{},severityTotals:{Critical:0,High:fs.length},verificationTotals:{},codeQualitySignals:[],limitations:[],aiAvailable:false} as unknown as ScanResult;
}
test('review state is restricted to supported annotations',()=>{
  assert.equal(parseReviewState('reviewed'),'reviewed');
  assert.equal(parseReviewState('fixed'),null);
  assert.equal(parseReviewState({state:'reviewed'}),null);
});
test('comparison uses exact fingerprints and refuses incompatible or same scan',()=>{
  const previous=fixture('first',[finding('a'),finding('b')]);
  const current=fixture('second',[finding('b'),finding('c')]);
  assert.deepEqual(compareScanFindings(current,previous),{matched:1,newlyObserved:1,notObserved:1,incomplete:true});
  assert.equal(compareScanFindings(current,current),null);
  assert.equal(compareScanFindings({...current,mode:'backend'},previous),null);
  assert.equal(compareScanFindings({...current,project:{...current.project,projectName:'another'}},previous),null);
});
test('SARIF export excludes source, raw fingerprints and absolute paths',()=>{
  const scan=fixture('report',[finding('SYNTHETIC_PRIVATE_FINGERPRINT','src/my file.ts'),finding('other','C:/private/config.ts'),finding('third','../private.ts')]);
  const report=buildSarifReport(scan), text=JSON.stringify(report);
  assert.equal(report.version,'2.1.0');
  assert.equal(report.runs[0].results.length,3);
  assert.equal(report.runs[0].tool.driver.rules.length,1);
  assert.match(text,/src\/my%20file\.ts/);
  assert.ok(!text.includes('SYNTHETIC_PRIVATE'));
  assert.ok(!text.includes('C:/private'));
  assert.ok(!text.includes('../private'));
});
test('review persists through SQLite close and reopen, without changing evidence or severity',async()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'sentinel-review-test-')), db=path.join(dir,'test.sqlite');
  const scanId=crypto.randomUUID();
  let repo=new SqliteScanRepository(db);
  try {
    const owner=await repo.getOrCreateWorkspaceByTokenHash('synthetic-review-workspace');
    await repo.createScan({scanId,ownerWorkspaceId:owner,projectName:'review-test',sourceType:'folder',mode:'fullstack',stages:[]});
    const original=finding('a');
    await repo.saveScanResult(scanId,fixture(scanId,[original]));
    const review={state:'reviewed' as const,reason:REVIEW_REASON.reviewed,reviewedAt:new Date().toISOString()};
    assert.equal(await repo.updateFindingReview(scanId,original.id,review),true);
    assert.equal(await repo.updateFindingReview(scanId,'F-9999',review),false);
    await repo.close();repo=new SqliteScanRepository(db);
    const saved=await repo.getFinding(scanId,original.id);
    assert.deepEqual(saved,{...original,review,reviewHistory:[review]});
    const scan=await repo.getScan(scanId);
    assert.deepEqual(scan?.result?.findings[0].review,review);
    const next={state:'remediation-planned' as const,reason:REVIEW_REASON['remediation-planned'],reviewedAt:new Date().toISOString()};
    await repo.updateFindingReview(scanId,original.id,next);
    await repo.close();repo=new SqliteScanRepository(db);
    assert.deepEqual((await repo.getFinding(scanId,original.id))?.reviewHistory,[review,next]);
    assert.deepEqual((await repo.getFinding(scanId,original.id))?.review,next);
  } finally {await repo.close();fs.rmSync(dir,{recursive:true,force:true});}
});

test('SBOM deduplicates dependency inventory and does not invent unresolved versions',()=>{
  const s=fixture('sbom',[]);
  const entry={ecosystem:'npm',packageName:'example-lib',resolvedVersion:'1.2.3',dependencyType:'direct',sourceFile:'private/path/package.json',isPinned:true} as const;
  s.project.dependencyInventories=[{ecosystem:'npm',manifestFiles:[],lockfiles:[],entries:[entry,entry,{...entry,packageName:'unresolved-lib',resolvedVersion:'^2',isUnresolvedConstraint:true},{...entry,packageName:'https://private.example/token'}],directCount:3,transitiveCount:0,unresolvedConstraintCount:1,parseErrors:[],note:'test'}];
  const bom=buildDependencySbom(s);
  assert.equal(bom.bomFormat,'CycloneDX');
  assert.equal(bom.specVersion,'1.6');
  assert.equal(bom.components.length,2);
  assert.equal(bom.components[0].version,'1.2.3');
  assert.equal(bom.components[1].version,undefined);
  assert.equal(bom.compositions[0].aggregate,'incomplete');
  assert.ok(!JSON.stringify(bom).includes('private'));
  assert.equal(buildDependencySbom(fixture('empty',[])).components.length,0);
});

function inventoryEntry(name:string, version?:string, ecosystem='npm'):DependencyInventoryEntry {
  return {ecosystem,packageName:name,resolvedVersion:version,dependencyType:'direct',sourceFile:'local/package.json',isPinned:!!version};
}
function inventoryReport(entries:DependencyInventoryEntry[], ecosystem='npm'):DependencyInventoryReport {
  return {ecosystem,manifestFiles:[],lockfiles:[],entries,directCount:entries.length,transitiveCount:0,unresolvedConstraintCount:entries.filter(e=>!e.resolvedVersion).length,parseErrors:[],note:'Synthetic inventory'};
}
test('inventory comparison groups version sets, deduplicates and keeps unknown versions distinct',()=>{
  const a=fixture('current',[]),b=fixture('baseline',[]);
  b.project.dependencyInventories=[inventoryReport([inventoryEntry('a','1.0.0'),inventoryEntry('a','2.0.0'),inventoryEntry('b','1.0.0'),inventoryEntry('c','1.0.0')])];
  a.project.dependencyInventories=[inventoryReport([inventoryEntry('a','2.0.0'),inventoryEntry('a','1.0.0'),inventoryEntry('a','1.0.0'),inventoryEntry('b','2.0.0'),inventoryEntry('d'),inventoryEntry('https://private.invalid/value')])];
  assert.deepEqual(compareDependencyInventories(a,b),{previousComponents:4,currentComponents:4,unchangedPackages:1,newlyListedPackages:1,noLongerListedPackages:1,changedVersionSets:1,packagesWithUnknownVersions:1,omittedEntries:1,reportedParseErrors:0,differentEcosystems:false});
  assert.deepEqual(compareScanFindings(a,b)?.inventory,compareDependencyInventories(a,b));
  assert.ok(!JSON.stringify(compareDependencyInventories(a,b)).includes('private'));
});
test('inventory comparison distinguishes absent, empty and differently scoped reports',()=>{
  const a=fixture('current',[]),b=fixture('baseline',[]);
  assert.equal(compareDependencyInventories(a,b),null);
  a.project.dependencyInventories=[inventoryReport([])];
  assert.equal(compareDependencyInventories(a,b),null);
  const prior=inventoryReport([inventoryEntry('sample','1.0','pypi')],'pypi');
  prior.parseErrors=[{file:'requirements.txt',message:'Synthetic parse warning'}];
  b.project.dependencyInventories=[prior];
  const result=compareDependencyInventories(a,b);
  assert.equal(result?.noLongerListedPackages,1);
  assert.equal(result?.differentEcosystems,true);
  assert.equal(result?.reportedParseErrors,1);
});
test('completed status alone does not establish complete comparison coverage',()=>{
  const a=fixture('current',[],'completed'),b=fixture('baseline',[],'completed');
  assert.equal(compareScanFindings(a,b)?.incomplete,true);
  const coverage={engineExecution:{unavailableEngines:0,partialEngines:0,failedEngines:0},securityChecks:{notTestedChecks:0,unsupportedChecks:0}} as ScanResult['coverage'];
  a.coverage=coverage;b.coverage=coverage;
  assert.equal(compareScanFindings(a,b)?.incomplete,false);
  a.coverage={...coverage,securityChecks:{...coverage.securityChecks,unsupportedChecks:1}};
  assert.equal(compareScanFindings(a,b)?.incomplete,true);
});
