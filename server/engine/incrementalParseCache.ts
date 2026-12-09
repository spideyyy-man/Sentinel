import { AsyncLocalStorage } from 'node:async_hooks';
import { createHash } from 'node:crypto';
import { serialize, deserialize } from 'node:v8';
import type { AstNode } from './astParser';

export const PARSE_CACHE_LIMITS={entries:128,accountedBytes:8*1024*1024,sourceChars:65536,entryBytes:512*1024,ttlMs:5*60*1000} as const;
export const PARSE_CACHE_POLICY='sentinel-parse-v2:babel-unambiguous-decorators-legacy-ts-jsx-error-recovery';
type Entry={workspace:string;path:string;code:string;payload:Buffer;checksum:string;bytes:number;created:number;expires:number};
type Stats={hits:number;misses:number;evictions:number;integrityFailures:number;invalidations:number};
const context=new AsyncLocalStorage<{cache:IncrementalParseCache;workspace:string}>();

/** Process-local syntax memo. Checksums detect accidental damage, not hostile process control. */
export class IncrementalParseCache {
  private readonly entries=new Map<string,Entry>();
  private bytes=0;
  private closed=false;
  private stats:Stats={hits:0,misses:0,evictions:0,integrityFailures:0,invalidations:0};
  constructor(private readonly clock:()=>number=Date.now){}
  private key(workspace:string,path:string,code:string){
    return createHash('sha256').update(JSON.stringify([PARSE_CACHE_POLICY,workspace,path,code]),'utf16le').digest('hex');
  }
  private checksum(key:string,payload:Buffer){
    return createHash('sha256').update(key,'ascii').update(payload).digest('hex');
  }
  private remove(key:string){
    const item=this.entries.get(key);
    if(item){this.bytes-=item.bytes;this.entries.delete(key);this.stats.evictions++;}
  }
  prune(){
    const now=this.clock();
    for(const [key,item] of this.entries)if(!Number.isFinite(now)||now<item.created||item.expires<=now)this.remove(key);
  }
  invalidateWorkspace(workspace:string){
    for(const [key,item] of this.entries)if(item.workspace===workspace){this.remove(key);this.stats.invalidations++;}
  }
  clear(){this.stats.invalidations+=this.entries.size;this.entries.clear();this.bytes=0;}
  close(){this.closed=true;this.clear();}
  summary(){this.prune();return {...this.stats,entries:this.entries.size,accountedBytes:this.bytes};}
  parse(workspace:string,path:string,code:string,parseFresh:()=>AstNode|null):AstNode|null{
    if(this.closed||!workspace||workspace.length>512||path.length>2048)return parseFresh();
    this.prune();
    if(code.length>PARSE_CACHE_LIMITS.sourceChars){
      for(const [key,item] of this.entries)if(item.workspace===workspace&&item.path===path){this.remove(key);this.stats.invalidations++;}
      return parseFresh();
    }
    const key=this.key(workspace,path,code), existing=this.entries.get(key);
    // Keep only the current source version for a workspace/path; other paths are independent.
    for(const [oldKey,item] of this.entries)if(oldKey!==key&&item.workspace===workspace&&item.path===path){this.remove(oldKey);this.stats.invalidations++;}
    if(existing){
      if(existing.workspace===workspace&&existing.path===path&&existing.code===code){
        try{
          if(!Buffer.isBuffer(existing.payload)||existing.payload.length>PARSE_CACHE_LIMITS.entryBytes||
            this.checksum(key,existing.payload)!==existing.checksum)throw new Error('Cached syntax integrity mismatch');
          const ast=deserialize(existing.payload) as AstNode;
          if(ast?.type!=='File'||!Array.isArray(ast.errors)||ast.errors.length!==0)throw new Error('Invalid cached syntax');
          this.entries.delete(key);this.entries.set(key,existing);this.stats.hits++;
          return ast;
        }catch{this.stats.integrityFailures++;this.remove(key);}
      }else{this.stats.integrityFailures++;this.remove(key);}
    }
    this.stats.misses++;
    const ast=parseFresh();
    if(this.closed||!ast||ast.type!=='File'||!Array.isArray(ast.errors)||ast.errors.length!==0)return ast;
    try{
      const created=this.clock();
      if(!Number.isFinite(created))return ast;
      const payload=serialize(ast);
      const bytes=payload.length+2*(workspace.length+path.length+code.length)+256;
      if(bytes>PARSE_CACHE_LIMITS.entryBytes)return ast;
      while(this.entries.size>=PARSE_CACHE_LIMITS.entries||this.bytes+bytes>PARSE_CACHE_LIMITS.accountedBytes){
        const oldest=this.entries.keys().next().value;
        if(oldest===undefined)break;
        this.remove(oldest);
      }
      this.entries.set(key,{workspace,path,code,payload,checksum:this.checksum(key,payload),bytes,created,expires:created+PARSE_CACHE_LIMITS.ttlMs});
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
