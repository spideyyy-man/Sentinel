import test from 'node:test';
import assert from 'node:assert/strict';
import { IncrementalParseCache, PARSE_CACHE_LIMITS, withIncrementalParseCache } from '../../server/engine/incrementalParseCache';
import { parseSourceAst, walkAst } from '../../server/engine/astParser';
import { runLayer2AstAnalysis } from '../../server/engine/layer2AstAnalyzer';
import type { IngestedFile } from '../../shared/types';

const code='export const value: number = 42;';
test('exact syntax reuse preserves traversal and does not share mutable trees',()=>{
  const cache=new IncrementalParseCache();
  const parse=()=>withIncrementalParseCache(cache,'workspace-a',()=>parseSourceAst(code,'src/a.ts'));
  const first=parse()!;
  const nodes=(ast:unknown)=>{const out:unknown[]=[];walkAst(ast,n=>{out.push([n.type,n.start,n.end,n.loc]);});return JSON.parse(JSON.stringify(out));};
  const expected=nodes(first);
  first.type='modified-by-consumer';
  const second=parse()!;
  assert.equal(second.type,'File');
  assert.deepEqual(nodes(second),expected);
  assert.equal(cache.summary().hits,1);
  cache.close();
});
test('workspace, path and exact source edits cannot reuse another syntax entry',()=>{
  const cache=new IncrementalParseCache();
  const parse=(workspace:string,path:string,source:string)=>withIncrementalParseCache(cache,workspace,()=>parseSourceAst(source,path));
  parse('a','a.ts',code);parse('b','a.ts',code);parse('a','b.ts',code);parse('a','a.ts',code.replace('42','43'));
  assert.equal(cache.summary().hits,0);assert.equal(cache.summary().misses,4);
  parse('a','a.ts',code);
  assert.equal(cache.summary().hits,0); // Previous version was invalidated.
  assert.equal(cache.summary().misses,5);
  parse('a','a.ts',code);
  assert.equal(cache.summary().hits,1);
  cache.close();
});
test('failed or recovered parses are not cached and expiry and close prevent reuse',()=>{
  let now=1000;const cache=new IncrementalParseCache(()=>now);
  const parse=(source:string)=>withIncrementalParseCache(cache,'a',()=>parseSourceAst(source,'a.ts'));
  parse('const =');parse('const =');assert.equal(cache.summary().entries,0);
  parse(code);assert.equal(cache.summary().entries,1);
  now+=PARSE_CACHE_LIMITS.ttlMs;parse(code);assert.equal(cache.summary().hits,0);
  cache.close();parse(code);assert.equal(cache.summary().entries,0);
});
test('cache bounds retained entries and accounted bytes',()=>{
  const cache=new IncrementalParseCache();
  for(let i=0;i<PARSE_CACHE_LIMITS.entries+10;i++){
    withIncrementalParseCache(cache,'a',()=>parseSourceAst(code,'file-'+i+'.ts'));
  }
  const summary=cache.summary();
  assert.ok(summary.entries<=PARSE_CACHE_LIMITS.entries);
  assert.ok(summary.accountedBytes<=PARSE_CACHE_LIMITS.accountedBytes);
  assert.ok(summary.evictions>0);
  cache.close();
});
test('file-local analysis is recomputed and equivalent on warm syntax reuse',()=>{
  const cache=new IncrementalParseCache();
  const file=(path:string,content:string):IngestedFile=>({path,content,size:Buffer.byteLength(content)});
  const original=[file('src/app.ts',code),file('src/other.ts','export function twice(n:number){return n*2;}')];
  const fresh=runLayer2AstAnalysis(original,'fullstack');
  const analyze=(files:IngestedFile[])=>withIncrementalParseCache(cache,'a',()=>runLayer2AstAnalysis(files,'fullstack'));
  assert.deepEqual(analyze(original),fresh);
  assert.deepEqual(analyze(original),fresh);
  assert.ok(cache.summary().hits>0);
  const edited=[file('src/app.ts',code.replace('42','43')),original[1]];
  assert.deepEqual(analyze(edited),runLayer2AstAnalysis(edited,'fullstack'));
  cache.close();
});

test('corrupted serialized syntax is discarded and parsed fresh',()=>{
  const cache=new IncrementalParseCache();
  const parse=()=>withIncrementalParseCache(cache,'a',()=>parseSourceAst(code,'a.ts'));
  const fresh=parse()!;
  // Controlled in-process fault injection against an otherwise private implementation detail.
  const entries=(cache as unknown as {entries:Map<string,{payload:Buffer}>}).entries;
  const entry=[...entries.values()][0];
  entry.payload[0]^=0xff;
  const recovered=parse()!;
  const canonical=(v:unknown)=>JSON.parse(JSON.stringify(v));
  assert.deepEqual(canonical(recovered),canonical(fresh));
  assert.equal(cache.summary().integrityFailures,1);
  assert.equal(cache.summary().hits,0);
  parse();assert.equal(cache.summary().hits,1);
  cache.close();
});
test('workspace invalidation preserves other workspaces and clears only aggregate state',()=>{
  const cache=new IncrementalParseCache();
  const parse=(workspace:string)=>withIncrementalParseCache(cache,workspace,()=>parseSourceAst(code,'a.ts'));
  parse('a');parse('b');
  cache.invalidateWorkspace('a');
  assert.equal(cache.summary().entries,1);assert.equal(cache.summary().invalidations,1);
  parse('b');assert.equal(cache.summary().hits,1);
  parse('a');assert.equal(cache.summary().misses,3);
  cache.clear();assert.equal(cache.summary().entries,0);assert.equal(cache.summary().accountedBytes,0);
  cache.close();
});
test('clock rollback invalidates reusable entries',()=>{
  let time=1000;const cache=new IncrementalParseCache(()=>time);
  const parse=()=>withIncrementalParseCache(cache,'a',()=>parseSourceAst(code,'a.ts'));
  parse();time=999;parse();
  assert.equal(cache.summary().hits,0);assert.equal(cache.summary().misses,2);
  time=NaN;parse();assert.equal(cache.summary().entries,0);
  cache.close();
});
test('oversized and invalid replacements invalidate old versions',()=>{
  const cache=new IncrementalParseCache();
  const parse=(source:string)=>withIncrementalParseCache(cache,'a',()=>parseSourceAst(source,'a.ts'));
  parse(code);
  parse('const =');assert.equal(cache.summary().entries,0);
  parse(code);
  parse(' '.repeat(PARSE_CACHE_LIMITS.sourceChars+1));assert.equal(cache.summary().entries,0);
  parse(code);assert.equal(cache.summary().hits,0);
  cache.close();
});
