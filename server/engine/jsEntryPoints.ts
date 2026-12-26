/**
 * Handlers that no `app.get(...)` announces: Next.js route files, server actions and GraphQL resolvers. Whoever knows
 * the address can call each of them, so the access model asks the same questions about them as about any other route.
 */
import { getStringValue, nodeText, walkAst, type AstNode } from './astParser';
import type { ParsedModule } from './taintGraph';

export type EntryKind = 'next' | 'action' | 'graphql';
export interface EntryPoint {
  mod: ParsedModule; fn: AstNode; kind: EntryKind; name: string; method: string; path: string;
  /** A file of its own answers under `middleware.ts`, or the GraphQL context refuses strangers. */
  guard?: string;
  /** Decorated class method. */
  owner?: string; decorated?: AstNode;
  guards: { text: string; role: boolean }[];
}

/** The parts of a handler that each answer one request method; null when they share code that may refuse the caller. */
function methodBranches(main: AstNode, text: (n: AstNode) => string): { method: string; fn: AstNode }[] | null {
  const body = main.body as AstNode;
  if (body?.type !== 'BlockStatement') return null;
  const found: { method: string; fn: AstNode }[] = [];
  const asRoute = (part: AstNode, method: string) => found.push({ method: method.toLowerCase(), fn: { ...main, type: 'ArrowFunctionExpression', body: part, start: part.start, end: part.end, loc: part.loc } as AstNode });
  let before = '';
  for (const stmt of (body.body as AstNode[]) ?? []) {
    let any = false;
    for (let at: AstNode | undefined = stmt; at?.type === 'IfStatement'; at = at.alternate as AstNode | undefined) {
      const method = /^\(?\s*(?:req|request)\.method\s*===?\s*['"](\w+)['"]\s*\)?$/.exec(text(at.test as AstNode))?.[1];
      if (method && (at.consequent as AstNode).type === 'BlockStatement') { asRoute(at.consequent as AstNode, method); any = true; }
    }
    if (stmt.type === 'SwitchStatement' && /^(?:req|request)\.method$/.test(text(stmt.discriminant as AstNode))) for (const c of stmt.cases as AstNode[]) {
      const method = c.test ? getStringValue(c.test as AstNode) : null;
      if (method) { asRoute(((c.consequent as AstNode[])[0]?.type === 'BlockStatement' ? (c.consequent as AstNode[])[0] : { ...c, type: 'BlockStatement', body: c.consequent }) as AstNode, method); any = true; }
    }
    if (!any && !found.length) before += text(stmt);
  }
  return found.length >= 2 && !SIGNS_IN.test(before) && !/\buser\b/i.test(before) ? found : null;
}

export const MOUNT_GUARD = 'guard of the GraphQL address';

const isFunction = (n: AstNode | undefined | null) => !!n && /^(?:FunctionDeclaration|FunctionExpression|ArrowFunctionExpression|ObjectMethod|ClassMethod)$/.test(n.type);
const keyOf = (n: AstNode) => String((n.key as AstNode | undefined)?.name ?? getStringValue(n.key as AstNode) ?? '');
const READS = /^(?:get|list|fetch|find|load|read|search|export|view|show|my|all)|^(?!create|add|update|delete|remove|set|save|send|reset|clear|mark|import)\w*s$/i;
const SIGNS_IN = /cookie|session|token|jwt|auth/i;

interface Gate { covers: (path: string) => boolean; /** Refuses by role too. */ role: boolean; /** Headers that only the gate can fill in: it removes what the visitor sent. */ headers: string[] }

/** Which addresses the project's `middleware.ts` (`proxy.ts`) refuses to strangers. */
function middlewareGuard(mods: ParsedModule[]): Gate {
  const none: Gate = { covers: () => false, role: false, headers: [] };
  const file = mods.find((m) => /(?:^|\/)(?:middleware|proxy)\.[jt]s$/.test(m.file.path) && /\bmatcher\b|NextRequest|next\/server|clerk|next-auth/.test(m.file.content))
    // SvelteKit and Nuxt run these before every request.
    ?? mods.find((m) => /(?:^|\/)(?:hooks\.server|server\/middleware\/[\w.-]+)\.[jt]s$/.test(m.file.path) && SIGNS_IN.test(m.file.content) && /redirect|\b40[13]\b/.test(m.file.content));
  if (!file) return none;
  const bare = (m: ParsedModule) => m.file.content.replace(/\/\*[\s\S]*?\*\/|(?<![:'"])\/\/[^\n]*/g, '');
  let code = bare(file);
  // `export default (request) => dashboardGuard(request)`: the asking is done in the file it hands over to.
  if (!SIGNS_IN.test(code)) for (const i of file.imports.values()) {
    const next = i.targetFilePath && mods.find((m) => m.file.path === i.targetFilePath);
    if (next) code += `\n${bare(next)}`;
  }
  const headers = [...code.matchAll(/\.set\(\s*['"](x-[\w-]+)['"]/gi)].map((m) => m[1]).filter((h) => new RegExp(`\\.delete\\(\\s*['"]${h}['"]`, 'i').test(code));
  if (!SIGNS_IN.test(code) || !/redirect|\b40[13]\b|clerk|next-auth|\bauth\b/i.test(code)) return { ...none, headers };
  const matcher = /\bmatcher\s*:\s*(\[[\s\S]*?\]|['"`][^'"`\n]*['"`])/.exec(code)?.[1];
  const patterns = matcher ? [...matcher.matchAll(/['"`]([^'"`\n]+)['"`]/g)].map((m) => m[1]) : ['/(.*)'];
  // `if (pathname.startsWith('/api')) return NextResponse.next()`, or only what lies under one page is asked about.
  const letsApiPass = /startsWith\(\s*['"]\/api\/?['"]\s*\)[^;{]*\)\s*\{?\s*return\s+(?:NextResponse\.next|undefined|;)/.test(code);
  const only = [...code.matchAll(/(?:protected\w*|private\w*)\s*(?::[^=\n]+)?=\s*(\[[^\]]*\]|['"][^'"]*['"])/gi)].flatMap((m) => [...m[1].matchAll(/['"](\/[^'"]*)['"]/g)].map((x) => x[1]));
  const covers = (path: string) => {
    const api = path.startsWith('/api');
    if (api && letsApiPass) return false;
    if (only.length && !only.some((o) => path.startsWith(o.replace(/[(:*].*$/, '')))) return false;
    return patterns.some((p) => (/\(\?!/.test(p) ? !(api && /\(\?![^)]*\bapi\b/.test(p)) : path.startsWith(p.replace(/\/?[(:*].*$/, '') || '/')));
  };
  return { covers, role: /\bif\s*\(\s*!\s*(?:await\s+)?(?:\w+\.)*has_?(?:role|permission)\w*\(/i.test(code), headers };
}

export function collectEntryPoints(mods: ParsedModule[], code: string): EntryPoint[] {
  const out: EntryPoint[] = [];
  const gate = middlewareGuard(mods);
  const guardOf = (url: string, fn?: string) => (gate.covers(url) ? (gate.role ? 'middleware role' : 'middleware')
    // `const email = req.headers['x-user-email']; if (!email) return 401`
    : fn && /\b40[13]\b/.test(fn) && gate.headers.some((h) => fn.toLowerCase().includes(h.toLowerCase())) ? 'middleware' : undefined);
  const contextRefuses = /\bcontext\s*:\s*(?:async\s*)?\([^)]*\)\s*=>[\s\S]{0,500}?\bthrow\b|graphql-shield|schemaDirectives|@auth\b[^\n]*\bon\s+FIELD|shield\(/.test(code);
  // `app.use('/graphql', signedIn, graphqlHTTP(...))`
  const mount = /\.(?:use|all|post)\(\s*['"`][^'"`\n]*['"`]\s*,([^;{}]*?)\b(?:graphqlHTTP|createHandler|expressMiddleware|createYoga|yoga|graphqlExpress)\b/.exec(code)?.[1] ?? '';
  const mountGuard = /auth|login|logged|signed|jwt|passport|protect|guard|session/i.test(mount) ? MOUNT_GUARD : undefined;
  const roots = new Set([...code.matchAll(/\brootValue(?:\s*:\s*(?:[\w$]+\.)*([\w$]+))?\s*[,}\n]/g)].map((m) => m[1] ?? 'rootValue'));
  const usesRoles = /@Roles\(/.test(code);

  for (const mod of mods) {
    const src = mod.file.content;
    const path = mod.file.path.replace(/\\/g, '/');
    const program = (mod.ast.type === 'File' ? mod.ast.program : mod.ast) as AstNode;
    const text = (n: AstNode | null | undefined) => nodeText(src, n);

    const app = /(?:^|\/)app\/((?:.*\/)?)route\.[jt]sx?$/.exec(path);
    const page = /(?:^|\/)pages\/(api\/.*?)(?:\/index)?\.[jt]sx?$/.exec(path);
    // Remix and React Router (`app/routes/admin.users.$id.tsx`), SvelteKit (`routes/admin/+server.ts`), Nuxt (`server/api/users.get.ts`)
    const remix = /(?:^|\/)app\/routes\/(.*?)(?:\/(?:route|index))?\.[jt]sx?$/.exec(path)?.[1];
    const svelte = /(?:^|\/)routes\/((?:.*\/)?)\+(?:server|page\.server|layout\.server)\.[jt]s$/.exec(path)?.[1];
    const nuxt = /(?:^|\/)server\/(?:api|routes)\/(.*?)(?:\.(get|post|put|patch|delete))?\.[jt]s$/.exec(path);
    const fileRoute = remix?.replace(/\./g, '/').split('/').filter((part) => !part.startsWith('_')).join('/').replace(/\$(\w*)/g, ':$1') ?? svelte ?? (nuxt && `api/${nuxt[1]}`);
    const isAction = ((program.directives as AstNode[]) ?? []).some((d) => (d.value as AstNode).value === 'use server');
    const url = `/${(app?.[1] ?? page?.[1] ?? fileRoute ?? '').replace(/\([^)]*\)\//g, '').replace(/\[+(?:\.\.\.)?(\w+)\]+/g, ':$1')}`.replace(/(.)\/$/, '$1');
    const exported = (name: string, fn: AstNode) => {
      const base = { mod, fn, name, guards: [] };
      if (app && /^(?:GET|POST|PUT|PATCH|DELETE)$/.test(name)) out.push({ ...base, kind: 'next', method: name.toLowerCase(), path: url, guard: guardOf(url, text(fn)) });
      else if (remix !== undefined && /^(?:loader|action)$/.test(name)) out.push({ ...base, kind: 'next', method: name === 'loader' ? 'get' : 'post', path: url, guard: guardOf(url, text(fn)) });
      else if (svelte !== undefined && /^(?:load|GET|POST|PUT|PATCH|DELETE)$/.test(name)) out.push({ ...base, kind: 'next', method: name === 'load' ? 'get' : name.toLowerCase(), path: url, guard: guardOf(url, text(fn)) });
      else if (isAction && !app) out.push({ ...base, kind: 'action', method: READS.test(name) ? 'get' : 'post', path: '', guard: guardOf('/') });
    };
    const handler = nuxt && /\bdefineEventHandler\s*\(/.test(src) ? ((program.body as AstNode[]) ?? []).find((s) => s.type === 'ExportDefaultDeclaration') : undefined;
    const nuxtFn = ((handler?.declaration as AstNode | undefined)?.arguments as AstNode[] | undefined)?.find(isFunction);
    if (nuxtFn) out.push({ mod, fn: nuxtFn, name: '', guards: [], kind: 'next', path: url, method: nuxt![2] ?? 'get', guard: guardOf(url, text(nuxtFn)) });
    if (app || page || isAction || remix !== undefined || svelte !== undefined) {
      const local = new Map<string, AstNode>();
      let main: AstNode | undefined;
      for (const stmt of (program.body as AstNode[]) ?? []) {
        const decl = (/^Export/.test(stmt.type) ? stmt.declaration : stmt) as AstNode | null;
        const pairs: [string, AstNode][] = decl?.type === 'VariableDeclaration'
          ? (decl.declarations as AstNode[]).filter((d) => isFunction(d.init as AstNode)).map((d) => [String((d.id as AstNode).name), d.init as AstNode])
          : isFunction(decl) ? [[String((decl!.id as AstNode | null)?.name ?? ''), decl!]] : [];
        // `export const actions = { delete: async ({ request }) => ... }`
        if (svelte !== undefined && decl?.type === 'VariableDeclaration') for (const d of decl.declarations as AstNode[]) if ((d.id as AstNode).name === 'actions') {
          const object = ((d.init as AstNode)?.type.startsWith('TS') ? (d.init as AstNode).expression : d.init) as AstNode;
          for (const p of (object?.properties as AstNode[] | undefined) ?? []) { const run = (p.type === 'ObjectMethod' ? p : p.value) as AstNode; if (isFunction(run)) out.push({ mod, fn: run, name: keyOf(p), guards: [], kind: 'next', path: url, method: 'post', guard: guardOf(url, text(run)) }); }
        }
        for (const [name, fn] of pairs) {
          local.set(name, fn);
          if (stmt.type === 'ExportNamedDeclaration') exported(name, fn);
        }
        if (stmt.type === 'ExportDefaultDeclaration') main = isFunction(decl) ? decl! : local.get(String(decl?.name ?? ''));
        // `export { handler as GET, handler as POST }`
        if (stmt.type === 'ExportNamedDeclaration' && !stmt.source) for (const s of (stmt.specifiers as AstNode[]) ?? []) {
          const fn = local.get(String((s.local as AstNode | undefined)?.name));
          if (fn) exported(String((s.exported as AstNode).name), fn);
        }
      }
      if (page && main) {
        // `if (req.method === 'GET') {...} else if (req.method === 'PUT') {...}` is several routes in one function, unless a sign-in is asked above them.
        const branches = methodBranches(main, text);
        if (branches) {
          for (const b of branches) out.push({ mod, fn: b.fn, name: '', guards: [], kind: 'next', path: url, method: b.method, guard: guardOf(url, text(main)) });
          continue;
        }
        const verbs = new Set([...text(main).matchAll(/\bmethod\s*(?:===?|!==?)\s*['"](GET|POST|PUT|PATCH|DELETE)['"]|\bcase\s+['"](GET|POST|PUT|PATCH|DELETE)['"]/g)].map((m) => (m[1] ?? m[2]).toLowerCase()));
        out.push({ mod, fn: main, name: '', guards: [], kind: 'next', path: url, method: verbs.size === 1 ? [...verbs][0] : verbs.size ? 'all' : 'get', guard: guardOf(url, text(main)) });
      }
      continue;
    }

    if (!/graphql|@Resolver|rootValue|\bresolvers?\b|\b(?:Query|Mutation)\b/i.test(src) && !roots.size) continue;
    const functions = new Map([...mod.functionsByName].map(([k, f]) => [k, f.node]));
    const member = (prop: AstNode, kind: 'get' | 'post' | null) => {
      const value = (prop.type === 'ObjectMethod' ? prop : prop.value) as AstNode | undefined;
      const fn = value?.type === 'Identifier' ? functions.get(String(value.name)) : value;
      const name = keyOf(prop);
      if (isFunction(fn)) out.push({ mod, fn: fn!, kind: 'graphql', name, method: kind ?? (READS.test(name) ? 'get' : 'post'), path: '', guards: [], guard: contextRefuses ? 'context' : mountGuard });
    };
    walkAst(mod.ast, (n) => {
      if (n.type === 'ObjectProperty' || n.type === 'VariableDeclarator') {
        const name = n.type === 'ObjectProperty' ? keyOf(n) : String((n.id as AstNode).name ?? '');
        const value = (n.type === 'ObjectProperty' ? n.value : n.init) as AstNode | undefined;
        if (value?.type !== 'ObjectExpression') return;
        const props = ((value.properties as AstNode[]) ?? []).filter((x) => x.type !== 'SpreadElement');
        if (/^(?:Query|Mutation)$/.test(name) && /graphql|resolver|gql|apollo|yoga/i.test(code)) for (const x of props) member(x, name === 'Query' ? 'get' : 'post');
        else if (name === 'rootValue' || (n.type === 'VariableDeclarator' && roots.has(name))) for (const x of props) member(x, null);
        return;
      }
      if (n.type !== 'ClassDeclaration') return;
      const named = (x: AstNode) => ((x.decorators as AstNode[] | undefined) ?? []).map((d) => {
        const e = d.expression as AstNode;
        return { node: d, name: String(((e.callee as AstNode | undefined) ?? e).name ?? ''), text: text(d) };
      });
      const own = named(n);
      if (!own.some((d) => d.name === 'Resolver')) return;
      const all = /\bAPP_GUARD\b|\.useGlobalGuards\(/.test(code);
      for (const m of ((n.body as AstNode).body as AstNode[]) ?? []) {
        const found = m.type === 'ClassMethod' ? named(m) : [];
        const verb = found.find((d) => /^(?:Query|Mutation)$/.test(d.name));
        if (!verb || found.some((d) => /public|skipauth|anonymous/i.test(d.name))) continue;
        const roles = [...own, ...found].some((d) => /^(?:Roles|Authorized)$/.test(d.name));
        const guards = [...own, ...found].filter((d) => /^(?:UseGuards|Roles|Auth\w*|\w*Permissions?|Acl|UseMiddleware)$/.test(d.name)).map((d) => ({
          text: d.text,
          // A `RolesGuard` lets everybody through where no `@Roles` says who may pass.
          role: /role|admin|permission|owner|polic|acl|abilit/i.test(usesRoles && !roles ? d.text.replace(/\bRoles?Guard\b/g, '') : d.text),
        }));
        if (all) guards.push({ text: 'module guard', role: roles });
        const name = keyOf(m);
        out.push({ mod, fn: m, kind: 'graphql', name, path: '', guards, decorated: verb.node, owner: String((n.id as AstNode | null)?.name ?? ''), method: verb.name === 'Query' ? 'get' : /^(?:create|add|register|send)/i.test(name) ? 'post' : 'patch' });
      }
    });
  }
  return out;
}
