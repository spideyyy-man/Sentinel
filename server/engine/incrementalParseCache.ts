import { AsyncLocalStorage } from 'node:async_hooks';
import { createHash } from 'node:crypto';
import { serialize, deserialize } from 'node:v8';
import type { AstNode } from './astParser';

export const PARSE_CACHE_LIMITS={entries:128,accountedBytes:8*1024*1024,sourceChars:65536,entryBytes:512*1024,ttlMs:5*60*1000} as const;
type Entry={workspace:string;path:string;code:string;payload:Buffer;bytes:number;expires:number};
type Stats={hits:number;misses:number;evictions:number};
const context=new AsyncLocalStorage<{cache:IncrementalParseCache;workspace:string}>();

/** Optional process-local syntax memo. Never caches findings, graphs, dependency results, or parse errors. */
export class IncrementalParseCache {
  private readonly entries=new Map<string,Entry>();
  private bytes=0;
  private closed=false;
  private stats:Stats={hits:0,misses:0,evictions:0};
  constructor(private readonly clock:()=>number=Date.now){}
  private key(workspace:string,path:string,code:string){
    return createHash('sha256').update(JSON.stringify(['sentinel-parse-v1',workspace,path,code]),'utf16le').digest('hex');
  }
  private remove(key:string){
    const item=this.entries.get(key);
    if(item){this.bytes-=item.bytes;this.entries.delete(key);this.stats.evictions++;}
  }
  prune(){
    const now=this.clock();
    for(const [key,item] of this.entries)if(item.expires<=now)this.remove(key);
  }
  clear(){this.entries.clear();this.bytes=0;}
  close(){this.closed=true;this.clear();}
  summary(){return {...this.stats,entries:this.entries.size,accountedBytes:this.bytes};}
  parse(workspace:string,path:string,code:string,parseFresh:()=>AstNode|null):AstNode|null{
    if(this.closed||!workspace||workspace.length>512||path.length>2048||code.length>PARSE_CACHE_LIMITS.sourceChars)return parseFresh();
    this.prune();
    const key=this.key(workspace,path,code), existing=this.entries.get(key);
    if(existing){
      if(existing.workspace===workspace&&existing.path===path&&existing.code===code){
        try{
          const ast=deserialize(existing.payload) as AstNode;
          if(ast?.type!=='File'||!Array.isArray(ast.errors)||ast.errors.length!==0)throw new Error('Invalid cached syntax');
          this.entries.delete(key);this.entries.set(key,existing);this.stats.hits++;
          return ast;
        }catch{this.remove(key);}
      }else this.remove(key);
    }
    this.stats.misses++;
    const ast=parseFresh();
    // Recoverable parser errors must remain freshly evaluated; no negative caching.
    if(!ast||ast.type!=='File'||!Array.isArray(ast.errors)||ast.errors.length!==0)return ast;
    try{
      const payload=serialize(ast);
      const bytes=payload.length+2*(workspace.length+path.length+code.length)+128;
      if(bytes>PARSE_CACHE_LIMITS.entryBytes)return ast;
      while(this.entries.size>=PARSE_CACHE_LIMITS.entries||this.bytes+bytes>PARSE_CACHE_LIMITS.accountedBytes){
        const oldest=this.entries.keys().next().value;
        if(oldest===undefined)break;
        this.remove(oldest);
      }
      this.entries.set(key,{workspace,path,code,payload,bytes,expires:this.clock()+PARSE_CACHE_LIMITS.ttlMs});
      this.bytes+=bytes;
    }catch{/* Unsupported serialization is an ordinary uncached parse. */}
    return ast;
  }
}
export function withIncrementalParseCache<T>(cache:IncrementalParseCache,workspace:string,fn:()=>T):T{
  return context.run({cache,workspace},fn);
}
export function memoizedSourceParse(code:string,path:string,parseFresh:()=>AstNode|null):AstNode|null{
  const active=context.getStore();
  return active?active.cache.parse(active.workspace,path,code,parseFresh):parseFresh();
}
