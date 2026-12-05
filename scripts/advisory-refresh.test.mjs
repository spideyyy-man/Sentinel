import test from 'node:test';
import assert from 'node:assert/strict';
import {selectQueries,refreshAdvisories,compareAdvisories,MAX_AGE_MS} from './advisory-refresh.mjs';
import {parseAdvisoryObservation} from '../shared/advisoryObservation.mjs';

function component(name,version,ecosystem='npm',status='reported-resolved'){
  return {name,version,properties:[{name:'sentinel:ecosystem',value:ecosystem},{name:'sentinel:versionStatus',value:status}]};
}
function bom(components=[component('example','1.2.3')]){
  return {bomFormat:'CycloneDX',specVersion:'1.6',metadata:{properties:[{name:'sentinel:inventoryScope',value:'Manifest inventory'},{name:'sentinel:omittedEntries',value:'0'}]},components};
}
const respond=body=>new Response(JSON.stringify(body),{status:200});
test('selects only unique exact supported versions and excludes unresolved constraints',()=>{
  const selected=selectQueries(bom([component('example','1.2.3'),component('example','1.2.3'),component('python-example','2.0rc1','pypi'),component('example','^1.2.3'),component('other','2.0.0','npm','unresolved'),component('private/path','1.2.3')]));
  assert.equal(selected.queries.length,2);assert.equal(selected.skipped,3);
  assert.equal(selected.omittedEntries,0);
  assert.ok(selected.queries.some(q=>q.package.ecosystem==='PyPI'));
});
test('refresh requires affirmative network consent and respects offline mode',async()=>{
  let calls=0;
  const fetchImpl=async()=>{calls++;return respond({results:[{}]});};
  await assert.rejects(refreshAdvisories(bom(),{fetchImpl}));
  const old=process.env.SENTINEL_OFFLINE_MODE;
  try{
    process.env.SENTINEL_OFFLINE_MODE='true';
    await assert.rejects(refreshAdvisories(bom(),{online:true,fetchImpl}));
    assert.equal(calls,0);
  }finally{if(old===undefined)delete process.env.SENTINEL_OFFLINE_MODE;else process.env.SENTINEL_OFFLINE_MODE=old;}
});
test('mocked refresh queries only selected metadata and retains aggregate matches',async()=>{
  const result=await refreshAdvisories(bom(),{online:true,fetchImpl:async(url,init)=>{
    assert.equal(url,'https://api.osv.dev/v1/querybatch');assert.equal(init.redirect,'error');
    assert.deepEqual(JSON.parse(init.body),{queries:[{package:{name:'example',ecosystem:'npm'},version:'1.2.3'}]});
    return respond({results:[{vulns:[{id:'TEST-ADVISORY'},{id:'TEST-ADVISORY'}]}]});
  }});
  assert.equal(result.matches.length,1);assert.equal(result.verified,false);
  assert.ok(!JSON.stringify(result).includes('example'));
});
test('malformed, paginated, oversized and unsuccessful responses cannot become empty success',async()=>{
  for(const response of [
    ()=>respond({results:[]}),
    ()=>respond({results:[{next_page_token:'more'}]}),
    ()=>respond({results:[{vulns:[{}]}]}),
    ()=>new Response('unavailable',{status:429}),
    ()=>new Response('x'.repeat(1024*1024+1)),
  ])await assert.rejects(refreshAdvisories(bom(),{online:true,fetchImpl:async()=>response()}));
});
test('comparison identifies newly observed matches, changed scope and stale evidence',async()=>{
  const refresh=ids=>refreshAdvisories(bom(),{online:true,fetchImpl:async()=>respond({results:[{vulns:ids.map(id=>({id}))}]})});
  const before=await refresh(['TEST-A']),after=await refresh(['TEST-A','TEST-B']);
  const result=compareAdvisories(before,after);
  assert.equal(result.status,'new-matches');assert.equal(result.newlyObserved,1);assert.equal(result.reassessmentRequired,true);
  assert.equal(compareAdvisories(after,after).status,'no-new-matches');
  assert.equal(compareAdvisories(before,{...after,skipped:1}).status,'inventory-differs');
  assert.equal(compareAdvisories(before,after,Date.parse(after.checkedAt)+MAX_AGE_MS).status,'stale-or-unavailable');
  assert.equal(compareAdvisories(before,{...after,verified:true}).status,'unavailable');
});

test('dashboard import strips extraneous data and rejects duplicate matches and unsafe fields',async()=>{
  const observation=await refreshAdvisories(bom(),{online:true,fetchImpl:async()=>respond({results:[{vulns:[{id:'TEST-A'}]}]})});
  const imported=parseAdvisoryObservation({...observation,raw:'PRIVATE',matches:[{...observation.matches[0],raw:'PRIVATE'}]});
  assert.ok(!JSON.stringify(imported).includes('PRIVATE'));
  assert.equal(compareAdvisories(observation,imported).status,'no-new-matches');
  for(const invalid of [{...observation,matches:[...observation.matches,...observation.matches]},{...observation,matches:[{component:'invalid',id:'TEST-A'}]},{...observation,verified:true}]){
    assert.throws(()=>parseAdvisoryObservation(invalid));
    assert.equal(compareAdvisories(observation,invalid).status,'unavailable');
  }
});
