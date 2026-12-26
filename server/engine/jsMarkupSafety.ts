/**
 * Decides whether a value written into a page as HTML can hold markup the project did not write itself.
 * Every part has to be harmless: text the code spells out, numbers, the project's own translations, or
 * the result of a function that escapes or only builds markup from such parts. Anything unknown is not harmless.
 */
import { posix } from 'node:path';
import { isNotShipped } from './filePurpose';
import type { IngestedFile } from '../../shared/types';
import { getMemberName, getStringValue, nodeText, parseSourceAst, walkAst, type AstNode } from './astParser';

/** Names that hold a number, a date or a generated key. */
export const NUMERIC = /^(?:id|_id|uuid|n|i|j|idx|index|x|y|w|h|width|height|count|total|sum|size|length|percent|pct|port|year|month|day|hours?|minutes?|seconds?|age|offset|\w+(?:Id|_id|At|_at|Count|_count|Index|Percent|Pct|Ms|Bytes|Width|Height|Total|Size|_date|Date))$/;
/** Text the project ships: `i18n.save`, `T.title`, `t('list.empty')`. */
export const OWN_TEXT = /^(?:(?:window|globalThis|self|this)\.)?(?:T|\$?[iI]18[nN]\w*|I18N\w*|\w+I18[nN]|translations?|locales?)\b/;
const TRANSLATE = /^(?:\$?t|_?tr|_tt?|__|translate|\$?n?p?gettext|\$?i18n)$/;
const ESCAPER = /^(?!.*(?:unescape|decode))(?:.*(?:sanitiz|purify|escape|encode(?:URI|HTML)|htmlentities).*|esc(?:[A-Z_]\w*)?)$/i;
const RENDERER = /^(?:renderToString|renderToStaticMarkup|codeToHtml|highlightAuto)$/;
/** A replacement that drops `<` or turns it into an entity (`\u003c` inside a script). */
const ENCODES = /^\s*(?:\/\[[^\]\n]*<[^\]\n]*\]\/\w*|\/<\/\w*|(['"`])<\1)\s*,\s*(?:['"`](?:&lt;|&#0*60;|&#x0*3c;|\\\\?u003c|\\\\?x3c|['"`])|(?!['"`]))/i;
const TO_NUMBER = /^(?:toFixed|toPrecision|getTime|get(?:UTC)?(?:FullYear|Month|Date|Day|Hours|Minutes|Seconds|Milliseconds)|toISOString|toUTCString|to(?:Locale)?(?:Date|Time)String|indexOf|lastIndexOf|findIndex|charCodeAt|includes|startsWith|endsWith|has|some|every|test)$/;
/** String and list methods whose result holds nothing the receiver did not. */
const KEEPS = /^(?:toString|toLocaleString|valueOf|trim\w*|slice|substr|substring|toUpperCase|toLowerCase|toLocale(?:Upper|Lower)Case|split|filter|sort|reverse|at|charAt|pop|shift|repeat|normalize|flat|values|keys|entries|get|find)$/;
/** Calls that hand back their arguments, including the reactive wrappers of the frameworks. */
const PASSES = /^(?:String|Array|Array\.(?:from|of)|Promise\.(?:all|resolve)|structuredClone|Object\.(?:keys|values|entries|freeze|assign|fromEntries)|JSON\.stringify|computed|ref|shallowRef|unref|toRaw|readonly|useMemo|memo|\$derived|\$state)$/;
const ADDS = /^(?:push|unshift|splice|add|set|append)$/;
const LOOPS = /^(?:map|flatMap|forEach|filter|find|some|every|sort)$/;
const BUDGET = 4000;

/** null: may carry foreign markup. Otherwise the parameters, by position, that have to be harmless too. */
type Verdict = ReadonlySet<number> | null;
/** `part`: stored in that property of the name, which stays the object it was. */
type Value = { node?: AstNode; param?: { fn: AstNode; index: number }; name?: string; part?: string };
interface Source { path: string; code: string; ast: AstNode; parents: Map<AstNode, AstNode | null>; scopes: Map<AstNode, Map<string, Value[]>>; functions: Map<string, AstNode[]>; implicit: Set<string> }
interface Context { src: Source; fn: AstNode | null }

/** Settings of whoever runs the project. */
const OPERATOR = /^(?:process|import\.meta)\.env\b/;

const SAFE: Verdict = new Set<number>();
const isFn = (n: AstNode | null | undefined) => !!n && /^(?:FunctionDeclaration|FunctionExpression|ArrowFunctionExpression|ObjectMethod|ClassMethod)$/.test(n.type);
const list = (v: unknown) => ((v as (AstNode | null)[] | undefined) ?? []).filter((x): x is AstNode => !!x);
const idName = (n: AstNode | null | undefined) => (n?.type === 'Identifier' ? String(n.name) : '');
const rootOf = (n: AstNode): AstNode => (/^(?:Optional)?MemberExpression$/.test(n.type) ? rootOf(n.object as AstNode) : n);

/** The scripts of a page or component with the lines kept; a server tag becomes `00`, a number no script writes. */
export function pageScripts(content: string): string {
  let out = '';
  let last = 0;
  for (const m of content.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)) {
    const start = m.index + m[0].indexOf('>') + 1;
    out += content.slice(last, start).replace(/[^\n]/g, '') + withoutServerTags(m[1]) + '\n;';
    last = start + m[1].length;
  }
  return out;
}

export const withoutServerTags = (script: string) => script.replace(/\{\{[\s\S]*?\}\}|\{%[\s\S]*?%\}|<%[\s\S]*?%>/g, (tag) => `00${'\n'.repeat(tag.split('\n').length - 1)}`);

function readSource(path: string, code: string): Source | null {
  const ast = parseSourceAst(code, path);
  if (!ast) return null;
  const src: Source = { path, code, ast, parents: new Map(), scopes: new Map([[ast, new Map()]]), functions: new Map(), implicit: new Set() };
  const scopeOf = (n: AstNode | null): Map<string, Value[]> => {
    for (let at = n; at; at = src.parents.get(at) ?? null) { const scope = src.scopes.get(at); if (scope) return scope; }
    return src.scopes.get(ast)!;
  };
  const declare = (target: AstNode | null | undefined, value: Value | null, scope: Map<string, Value[]>) => {
    if (!target) return;
    if (target.type === 'Identifier') scope.set(String(target.name), [...(scope.get(String(target.name)) ?? []), ...(value ? [value] : [])]);
    else if (target.type === 'AssignmentPattern') { declare(target.left as AstNode, value, scope); declare(target.left as AstNode, { node: target.right as AstNode }, scope); }
    else if (target.type === 'RestElement') declare(target.argument as AstNode, value, scope);
    else if (target.type === 'ArrayPattern') list(target.elements).forEach((e) => declare(e, value, scope));
    else if (target.type === 'ObjectPattern') {
      for (const p of list(target.properties)) declare((p.value ?? p.argument) as AstNode, value && { ...value, name: idName(p.key as AstNode) }, scope);
    }
  };
  const named = (name: string, fn: AstNode | undefined) => { if (name && isFn(fn)) src.functions.set(name, [...(src.functions.get(name) ?? []), fn!]); };
  const every = () => ({ visited: 0, limit: 400_000 });
  walkAst(ast, (n, parent) => {
    src.parents.set(n, parent);
    if (isFn(n)) {
      const scope = new Map<string, Value[]>();
      src.scopes.set(n, scope);
      list(n.params).forEach((p, index) => declare(p, { param: { fn: n, index }, name: idName(p.type === 'AssignmentPattern' ? (p.left as AstNode) : p) }, scope));
    }
    if (n.type === 'FunctionDeclaration') named(idName(n.id as AstNode), n);
    else if (n.type === 'VariableDeclarator') {
      named(idName(n.id as AstNode), n.init as AstNode);
      const loop = parent && src.parents.get(parent);
      const init = (n.init ?? (loop && /^For(?:Of|In)Statement$/.test(loop.type) ? loop.right : null)) as AstNode | null;
      declare(n.id as AstNode, init && { node: init }, scopeOf(parent));
    } else if (/^(?:ObjectMethod|ClassMethod)$/.test(n.type)) named(idName(n.key as AstNode), n);
    else if (/^(?:ObjectProperty|ClassProperty)$/.test(n.type)) named(idName(n.key as AstNode), n.value as AstNode);
    else if (n.type === 'AssignmentExpression') named(getMemberName(n.left as AstNode) ?? idName(n.left as AstNode), n.right as AstNode);
    else if (/^Import(?:Default|Namespace)?Specifier$/.test(n.type)) {
      declare(n.local as AstNode, { node: n, name: idName((n.imported ?? n.local) as AstNode) }, src.scopes.get(ast)!);
    } else if (n.type === 'CatchClause') declare(n.param as AstNode, {}, scopeOf(parent));
  }, null, every());
  // What is stored later counts as much as the first value.
  const store = (target: AstNode, value: AstNode) => {
    const root = rootOf(target);
    if (!/Pattern$/.test(root.type) && root.type !== 'Identifier') return;
    const names: string[] = [];
    if (root.type === 'Identifier') names.push(String(root.name));
    else walkAst(root, (t) => { if (t.type === 'Identifier') names.push(String(t.name)); });
    let held: AstNode | undefined;
    for (let at = target; at !== root; at = at.object as AstNode) held = at;
    // `rows = []` without a declaration makes a variable of the whole page.
    if (target.type === 'Identifier' && !bindings(src, names[0], target)) { src.scopes.get(ast)!.set(names[0], []); src.implicit.add(names[0]); }
    for (const name of names) bindings(src, name, target)?.push({ node: value, part: held && ((!held.computed && getMemberName(held)) || '') });
  };
  walkAst(ast, (n) => {
    if (n.type === 'AssignmentExpression') store(n.left as AstNode, n.right as AstNode);
    else if (n.type === 'CallExpression' && ADDS.test(getMemberName(n.callee as AstNode) ?? '')) for (const a of list(n.arguments)) store((n.callee as AstNode).object as AstNode, a);
  }, null, every());
  return src;
}

function bindings(src: Source, name: string, from: AstNode): Value[] | undefined {
  for (let at: AstNode | null = from; at; at = src.parents.get(at) ?? null) {
    const found = src.scopes.get(at)?.get(name);
    if (found) return found;
  }
  return src.scopes.get(src.ast)?.get(name);
}

/** Whether `import … from 'from'`, written in the file `by`, means the file at `path`. */
function isModule(path: string, from: string, by: string): boolean {
  const bare = (p: string) => p.replace(/\.(?:[cm]?[jt]sx?|vue|svelte)$/, '').replace(/\/index$/, '');
  if (/^\.\.?(?:\/|$)/.test(from)) return bare(path) === bare(posix.join(posix.dirname(by), from));
  // `@/lib/text` starts at a source folder the build settings name.
  return /^[@~#]\//.test(from) && `/${bare(path)}`.endsWith(`/${bare(from.slice(2))}`);
}

export class MarkupSafety {
  private readonly sources = new Map<string, Source | null>();
  private readonly verdicts = new Map<AstNode, Verdict>();
  private readonly active = new Set<unknown>();
  private definedIn: Map<string, Set<IngestedFile>> | undefined;
  private steps = 0;

  constructor(private readonly files: IngestedFile[]) {}

  /** The value of `find` in this script. The script is parsed once and kept, so pass nodes by position. */
  isSafe(path: string, code: string, node: AstNode | null | undefined): boolean {
    const src = this.source(path, code);
    if (!src || !node) return false;
    let own: AstNode | undefined;
    walkAst(src.ast, (n) => {
      if (own || n.end! < node.start! || n.start! > node.end!) return false;
      if (n.type === node.type && n.start === node.start && n.end === node.end) own = n;
      return !own;
    }, null, { visited: 0, limit: 400_000 });
    return !!own && this.judge(own, src);
  }

  /** An expression of a template, read against the component's own script. */
  isSafeExpression(file: IngestedFile, expression: string, loops: [string, string][] = []): boolean {
    const code = `${pageScripts(file.content)}\n${loops.map(([item, of]) => `const ${item} = (${of})[0];`).join('')}\n;(${expression});`;
    const src = readSource(`${file.path}.ts`, code);
    const last = src && list((src.ast.program as AstNode).body).pop();
    return !!last && last.type === 'ExpressionStatement' && this.judge(last.expression as AstNode, src!);
  }

  private judge(node: AstNode, src: Source): boolean {
    this.steps = 0;
    this.active.clear();
    return this.value(node, { src, fn: null }) !== null;
  }

  private source(path: string, code: string): Source | null {
    const key = `${path}\n${code.length}\n${code.slice(0, 200)}`;
    if (!this.sources.has(key)) this.sources.set(key, readSource(path, code));
    return this.sources.get(key)!;
  }

  /** Project files that define `name`, read only when a value depends on it. */
  private definitions(name: string, origin?: { from: string; by: string }): Source[] {
    if (!this.definedIn) {
      this.definedIn = new Map();
      const find = /(?:\bfunction\s*\*?\s+|\b(?:const|let|var)\s+)([\w$]+)|([\w$]+)\s*[:=]\s*(?:async\s+)?(?:function\b|\([^()]*\)\s*(?::[^=\n]+)?=>|[\w$]+\s*=>)|^[ \t]*(?:(?:async|static|public|private|protected)\s+)*([\w$]+)\s*\([^()\n]*\)\s*(?::[^{\n]+)?\{/gm;
      for (const file of this.files) {
        const path = file.path.replace(/\\/g, '/');
        if (isNotShipped(path) || !/\.(?:[cm]?[jt]sx?|vue|svelte|html?|ejs)$/i.test(path) || file.content.length > 600_000 || file.content.split('\n').some((l) => l.length > 5000)) continue;
        for (const m of file.content.matchAll(find)) {
          const key = m[1] ?? m[2] ?? m[3];
          if (!this.definedIn.has(key)) this.definedIn.set(key, new Set());
          this.definedIn.get(key)!.add(file);
        }
      }
    }
    const every = [...(this.definedIn.get(name) ?? [])];
    // Two files may each have an `esc`; the import says which one is meant, unless it goes through a file that only passes it on.
    const imported = origin ? every.filter((f) => isModule(f.path.replace(/\\/g, '/'), origin.from, origin.by)) : [];
    const files = imported.length ? imported : every;
    // shortcut: more than eight files defining one name are not told apart when no import settles it.
    if (files.length > 8) return [];
    return files.map((f) => (/\.[cm]?[jt]sx?$/i.test(f.path) ? this.source(f.path, f.content) : this.source(`${f.path}.${/\.(?:vue|svelte)$/i.test(f.path) ? 'ts' : 'js'}`, pageScripts(f.content)))).filter((s): s is Source => !!s);
  }

  private all(nodes: AstNode[], ctx: Context): Verdict {
    let out: Verdict = SAFE;
    for (const n of nodes) {
      const v = this.value(n, ctx);
      if (!v) return null;
      if (v.size) out = new Set([...out!, ...v]);
    }
    return out;
  }

  private value(n: AstNode | null | undefined, ctx: Context): Verdict {
    if (!n) return SAFE;
    if (++this.steps > BUDGET) return null;
    const text = () => nodeText(ctx.src.code, n);
    switch (n.type) {
      case 'NumericLiteral': return (n.extra as { raw?: string } | undefined)?.raw === '00' ? null : SAFE;
      case 'StringLiteral': case 'BooleanLiteral': case 'NullLiteral': case 'RegExpLiteral': case 'BigIntLiteral': case 'UnaryExpression': case 'UpdateExpression': return SAFE;
      case 'TemplateLiteral': return this.all(list(n.expressions), ctx);
      case 'TaggedTemplateExpression': return /^String\.raw$/.test(nodeText(ctx.src.code, n.tag as AstNode)) ? this.value(n.quasi as AstNode, ctx) : null;
      case 'BinaryExpression': return n.operator === '+' ? this.all([n.left as AstNode, n.right as AstNode], ctx) : SAFE;
      case 'LogicalExpression': return this.all(n.operator === '&&' ? [n.right as AstNode] : [n.left as AstNode, n.right as AstNode], ctx);
      case 'ConditionalExpression': return this.all([n.consequent as AstNode, n.alternate as AstNode], ctx);
      case 'ArrayExpression': return this.all(list(n.elements), ctx);
      case 'ObjectExpression': return this.all(list(n.properties).filter((p) => p.type !== 'ObjectMethod'), ctx);
      case 'ObjectProperty': return isFn(n.value as AstNode) ? SAFE : this.value(n.value as AstNode, ctx);
      case 'SpreadElement': case 'AwaitExpression': return this.value(n.argument as AstNode, ctx);
      case 'AssignmentExpression': return this.value(n.right as AstNode, ctx);
      case 'TSAsExpression': case 'TSNonNullExpression': case 'TSSatisfiesExpression': case 'TSTypeAssertion': case 'ParenthesizedExpression': return this.value(n.expression as AstNode, ctx);
      case 'FunctionExpression': case 'ArrowFunctionExpression': return this.returned(n, ctx);
      case 'NewExpression': return /^(?:Date|Intl\.\w+)$/.test(nodeText(ctx.src.code, n.callee as AstNode)) ? SAFE
        : /^(?:Map|Set|Array|String)$/.test(idName(n.callee as AstNode)) ? this.all(list(n.arguments), ctx) : null;
      case 'Identifier': return this.identifier(n, ctx);
      case 'MemberExpression': case 'OptionalMemberExpression': {
        const name = getMemberName(n) ?? '';
        // Markup read back from the page is already in the page.
        if (NUMERIC.test(name) || /^(?:inner|outer)HTML$/.test(name) || OWN_TEXT.test(text()) || OPERATOR.test(text())) return SAFE;
        return this.property(n, name, ctx) ?? this.value(n.object as AstNode, ctx);
      }
      case 'CallExpression': case 'OptionalCallExpression': return this.call(n, ctx);
      default: return null;
    }
  }

  /** `Lines.NEW` of an object the project spells out holds that entry and what is stored in it, not the rest of the object. */
  private property(n: AstNode, name: string, ctx: Context): Verdict | undefined {
    const object = idName(n.object as AstNode);
    if (!object || n.computed) return undefined;
    const own = bindings(ctx.src, object, n);
    const holders = own ? [{ src: ctx.src, values: own }] : this.definitions(object).map((src) => ({ src, values: src.scopes.get(src.ast)!.get(object) ?? [] })).filter((h) => h.values.length);
    if (holders.length !== 1) return undefined;
    const [{ src, values }] = holders;
    const literal = values.filter((v) => v.part === undefined);
    if (literal.length !== 1 || literal[0].node?.type !== 'ObjectExpression') return undefined;
    const held = list(literal[0].node.properties).find((p) => p.type === 'ObjectProperty' && !p.computed && (idName(p.key as AstNode) || getStringValue(p.key as AstNode)) === name);
    if (!held || isFn(held.value as AstNode)) return undefined;
    if (this.active.has(held)) return SAFE;
    this.active.add(held);
    const out = this.all([held.value as AstNode, ...values.filter((v) => v.node && (v.part === name || v.part === '')).map((v) => v.node!)], { src, fn: src === ctx.src ? ctx.fn : null });
    this.active.delete(held);
    return out;
  }

  private identifier(n: AstNode, ctx: Context): Verdict {
    const name = String(n.name);
    if (name === 'undefined' || name === 'NaN' || name === 'Infinity') return SAFE;
    let found = bindings(ctx.src, name, n);
    let src = ctx.src;
    if (found?.length === 1 && /^Import/.test(found[0].node?.type ?? '')) {
      const from = getStringValue((src.parents.get(found[0].node!) as AstNode | null)?.source as AstNode) ?? '';
      if (/\.(?:svg|html?|css|json|md|txt)(?:\?\w+)?$/.test(from)) return SAFE;
      return this.shared(found[0].name || name, { from, by: src.path });
    }
    // Another script of the page may write to it as well.
    if (found && src.implicit.has(name) && bindings(src, name, src.ast) === found && this.files.some((f) => !src.path.startsWith(f.path) && new RegExp(`(?<![\\w.$])${name.replace(/\$/g, '\\$')}\\s*(?:\\+?=(?!=)|\\.push\\()`).test(f.content))) return null;
    if (!found) return OWN_TEXT.test(name) || NUMERIC.test(name) ? SAFE : this.shared(name);
    if (this.active.has(found)) return SAFE;
    this.active.add(found);
    let out: Verdict = SAFE;
    for (const v of found) {
      const one = v.param ? this.parameter(v, ctx) : !v.node ? null
        : v.name !== undefined && NUMERIC.test(v.name) ? SAFE
          // A React state variable is whatever its setter was last given.
          : /\buse(?:State|Reducer|Context|Query|SWR)\b/.test(nodeText(src.code, v.node).slice(0, 60)) ? null : this.value(v.node, { src, fn: ctx.fn });
      if (!one) { out = null; break; }
      if (one.size) out = new Set([...out!, ...one]);
    }
    this.active.delete(found);
    return out;
  }

  /** A name another file declares at its top level: every declaration has to be harmless. */
  private shared(name: string, origin?: { from: string; by: string }): Verdict {
    const values = this.definitions(name, origin).flatMap((s) => (s.scopes.get(s.ast)!.get(name) ?? []).map((v) => ({ v, s })));
    if (!values.length || this.active.has(name)) return null;
    this.active.add(name);
    const safe = values.every(({ v, s }) => v.node && !/^Import/.test(v.node.type) && this.value(v.node, { src: s, fn: null }));
    this.active.delete(name);
    return safe ? SAFE : null;
  }

  private parameter(v: Value, ctx: Context): Verdict {
    const { fn, index } = v.param!;
    if (fn === ctx.fn) return NUMERIC.test(v.name ?? '') ? SAFE : new Set([index]);
    if (NUMERIC.test(v.name ?? '')) return SAFE;
    const call = ctx.src.parents.get(fn);
    if (call && /CallExpression$/.test(call.type) && list(call.arguments).includes(fn)) {
      const method = getMemberName(call.callee as AstNode) ?? '';
      if (LOOPS.test(method)) return index === 0 ? this.value((call.callee as AstNode).object as AstNode, ctx) : null;
      // The matched parts of a text hold nothing the text does not.
      if (/^replace(?:All)?$/.test(method)) return this.value((call.callee as AstNode).object as AstNode, ctx);
      if (method === 'reduce') return index === 0 ? this.value(list(call.arguments)[1], ctx) : index === 1 ? this.value((call.callee as AstNode).object as AstNode, ctx) : null;
      if (/^Array\.from$/.test(nodeText(ctx.src.code, call.callee as AstNode))) return this.value(list(call.arguments)[0], ctx);
      return null;
    }
    return this.fromCallers(fn, index, ctx);
  }

  /** A helper of one file that is only ever called there: what its callers pass is what it writes. */
  private fromCallers(fn: AstNode, index: number, ctx: Context): Verdict {
    const parent = ctx.src.parents.get(fn);
    const name = fn.type === 'FunctionDeclaration' ? idName(fn.id as AstNode) : parent?.type === 'VariableDeclarator' ? idName(parent.id as AstNode) : '';
    if (!name || ctx.src.functions.get(name)?.length !== 1) return null;
    const mention = new RegExp(`(?<![\\w$])${name.replace(/\$/g, '\\$')}(?![\\w$])`);
    // Another file, or an `onclick` of the same page, may call it too.
    let fixed = 0;
    // `onclick="addRow('list', 'Name')"` hands over texts of the page itself.
    const uses = (code: string) => code.replace(/\bon\w+\s*=\s*"(\w+)\((?:\s*'[^'<&{%]*'\s*,?)*\s*\);?"/g, (all, called) => (called === name ? (fixed++, '') : all)).split(mention).length;
    if (this.files.some((f) => !isNotShipped(f.path) && uses(f.content) > (ctx.src.path.startsWith(f.path) ? uses(ctx.src.code) : 1))) return null;
    const calls: AstNode[] = [];
    let escapes = false;
    walkAst(ctx.src.ast, (n, up) => {
      if (n.type !== 'Identifier' || n.name !== name) return;
      if (up && /CallExpression$/.test(up.type) && up.callee === n) calls.push(up);
      else if (up && !(up.type === 'FunctionDeclaration' || up.type === 'VariableDeclarator') && !(getMemberName(up) === name)) escapes = true;
    }, null, { visited: 0, limit: 400_000 });
    if (escapes || !(calls.length + fixed)) return null;
    return calls.every((c) => this.value(list(c.arguments)[index], { src: ctx.src, fn: null })) ? SAFE : null;
  }

  private returned(fn: AstNode, ctx: Context): Verdict {
    const body = fn.body as AstNode;
    if (body.type !== 'BlockStatement') return this.value(body, ctx);
    const values: AstNode[] = [];
    walkAst(body, (n) => {
      if (isFn(n)) return false;
      if (n.type === 'ReturnStatement' && n.argument) values.push(n.argument as AstNode);
      return undefined;
    });
    return this.all(values, ctx);
  }

  private apply(fns: { node: AstNode; src: Source }[], args: AstNode[], ctx: Context): Verdict {
    let out: Verdict = SAFE;
    for (const { node, src } of fns) {
      if (!this.verdicts.has(node)) {
        this.verdicts.set(node, SAFE);
        this.verdicts.set(node, this.returned(node, { src, fn: node }));
      }
      const v = this.verdicts.get(node)!;
      if (!v) return null;
      for (const i of v) {
        if (args.some((a) => a.type === 'SpreadElement')) return null;
        const given = this.value(args[i], ctx);
        if (!given) return null;
        out = new Set([...out!, ...given]);
      }
    }
    return out;
  }

  private helpers(name: string, ctx: Context, object?: AstNode) {
    if (object && !this.isNamespace(rootOf(object), ctx)) return [];
    const own = ctx.src.functions.get(name);
    if (own) return own.map((node) => ({ node, src: ctx.src }));
    const local = object ? idName(object) : name;
    const binding = local ? ctx.src.scopes.get(ctx.src.ast)!.get(local)?.find((v) => /^Import/.test(v.node?.type ?? '')) : undefined;
    const from = binding && getStringValue((ctx.src.parents.get(binding.node!) as AstNode | null)?.source as AstNode);
    return this.definitions(name, from ? { from, by: ctx.src.path } : undefined).flatMap((src) => (src.functions.get(name) ?? []).map((node) => ({ node, src })));
  }

  /** `res.json()` on a local value is not the project's own function of that name; `util.json()` may be. */
  private isNamespace(root: AstNode, ctx: Context): boolean {
    if (root.type === 'ThisExpression') return true;
    if (root.type !== 'Identifier') return false;
    const found = bindings(ctx.src, String(root.name), root)?.filter((v) => v.part === undefined);
    return !found || (found.length > 0 && found.every((v) => /^(?:Import\w+|ObjectExpression|NewExpression|FunctionExpression|ArrowFunctionExpression)$/.test(v.node?.type ?? '')
      || /^require\(/.test(v.node ? nodeText(ctx.src.code, v.node) : '')));
  }

  private call(n: AstNode, ctx: Context): Verdict {
    const callee = n.callee as AstNode;
    const args = list(n.arguments);
    const full = nodeText(ctx.src.code, callee);
    const member = getMemberName(callee);
    const name = member ?? idName(callee);
    const object = member === null ? undefined : (callee.object as AstNode);
    // Placeholders of a translation still print what they are given.
    if (TRANSLATE.test(name)) return this.all(args.slice(1), ctx);
    if (/^(?:Number|parseInt|parseFloat|Boolean|isNaN|BigInt|btoa|setTimeout|setInterval|requestAnimationFrame|encodeURI|encodeURIComponent|Number\.\w+|Math\.\w+|Date\.\w+|performance\.now|crypto\.randomUUID)$/.test(full)) return SAFE;
    if (PASSES.test(full)) return this.all(args, ctx);
    if (isFn(callee)) return this.returned(callee, ctx);
    if (object) {
      if (TO_NUMBER.test(name) || /\bIntl\.|NumberFormat|DateTimeFormat/.test(full)) return SAFE;
      // `$('<div/>').text(value).html()` is jQuery's own way of encoding.
      if (name === 'html' && !args.length && /\.text\([\s\S]+\)\.html$/.test(full)) return SAFE;
      if (name === 'createHTML') return this.value(args[0], ctx);
      if (name === 'replace' || name === 'replaceAll') {
        const source = args.map((a) => nodeText(ctx.src.code, a)).join(', ');
        if (ENCODES.test(source)) return SAFE;
        return /&lt;|&#/.test(nodeText(ctx.src.code, args[0])) ? null : this.all([object, ...args.slice(1)], ctx);
      }
      if (name === 'map' || name === 'flatMap') {
        const fn = args[0];
        if (isFn(fn)) return this.value(fn, ctx);
        // `rows.map(row)` with the function handed in: what the caller passes decides.
        if (idName(fn) && bindings(ctx.src, idName(fn), fn)?.every((v) => v.param)) return this.value(fn, ctx);
        const helpers = fn ? this.helpers(getMemberName(fn) ?? idName(fn), ctx) : [];
        return helpers.length ? this.apply(helpers, [object], ctx) : null;
      }
      if (name === 'reduce') return this.all(args, ctx);
      if (/^(?:join|concat|padStart|padEnd|fill)$/.test(name)) return this.all([object, ...args], ctx);
      // `api.get(...)` may be the project's own method; `text.trim()` is not.
      if (KEEPS.test(name) && !(/^(?:get|find|values|keys|entries)$/.test(name) && this.helpers(name, ctx, object).length)) return this.value(object, ctx);
    }
    if (RENDERER.test(name)) return SAFE;
    // A callback handed in is not the project's function of that name either.
    const helpers = !object && bindings(ctx.src, name, n)?.some((v) => v.param) ? [] : this.helpers(name, ctx, object);
    if (helpers.length) return this.apply(helpers, args, ctx);
    return ESCAPER.test(name) || /\bhe\.encode$/.test(full) ? SAFE : null;
  }
}
