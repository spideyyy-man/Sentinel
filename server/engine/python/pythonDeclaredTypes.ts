/**
 * What the declarations of a Python project say about a value before any of it runs: annotated types, the fields of
 * models and forms, FastAPI dependencies and the parameters of class based views.
 */
import {
  extractConstString,
  getDottedName,
  getKeywordArg,
  walkPyAst,
  type PyAnnAssign,
  type PyAssign,
  type PyAstNode,
  type PyBinOp,
  type PyCall,
  type PyListOrTuple,
  type PyModule,
  type PySubscript,
} from './pythonAstParser';
import { resolvePythonCallable, type PyClassSymbol, type PyFunctionSymbol, type PyModuleInfo, type PyRouteRecord, type PythonProjectGraph } from './pythonModuleGraph';

export interface DeclaredType {
  /** A number, or one of a fixed set of values, once the framework has accepted it. */
  tag?: 'int_cast' | 'strict_allowlist';
  cls?: PyClassSymbol;
}

const NUMERIC_TYPE = /^(?:int|float|bool|complex|UUID\d?|Decimal|date|datetime|time|timedelta|(?:Positive|Negative|NonNegative|NonPositive|Strict)(?:Int|Float)|StrictBool)$/;
const WRAPPER_TYPE = /^(?:Annotated|Optional|Union|List|Sequence|Set|FrozenSet|Tuple|Iterable|list|set|frozenset|tuple|Required|NotRequired|Final)$/;

const last = (dotted: string | null): string => (dotted || '').split('.').pop() || '';

/** `Query("a", pattern="^[a-z]+$")`: a pattern tied at both ends that does not admit any character. */
function anchoredPattern(node: PyAstNode | null | undefined): boolean {
  let found = false;
  walkPyAst(node, (n) => {
    if (n._type !== 'Call') return;
    const call = n as PyCall;
    const own = /^(?:Regex(?:Validator|Field)|Regexp)$/.test(last(getDottedName(call.func))) ? call.args[0] : undefined;
    const pattern = extractConstString(getKeywordArg(call, 'pattern') || getKeywordArg(call, 'regex') || own);
    if (pattern && /^(?:\^|\\A)/.test(pattern) && /(?:\$|\\Z)$/.test(pattern) && !/(?:^|[^\\])\.[*+]|\[\^/.test(pattern)) found = true;
  });
  return found;
}

/** Reads through `Optional[...]`, `X | None`, `Annotated[...]` and lists to what the value itself is. */
export function declaredType(graph: PythonProjectGraph, file: string, node: PyAstNode | null | undefined, depth = 0): DeclaredType {
  if (!node || depth > 6) return {};
  const inner = (n: PyAstNode) => declaredType(graph, file, n, depth + 1);
  const all = (nodes: PyAstNode[]): DeclaredType => {
    const parts = nodes.filter((n) => !(n._type === 'Constant' && (n as { value?: unknown }).value == null)).map(inner);
    if (parts.length === 1) return parts[0];
    return parts.length > 1 && parts.every((p) => p.tag) ? { tag: parts[0].tag } : {};
  };
  if (node._type === 'BinOp' && (node as PyBinOp).op === 'BitOr') return all([(node as PyBinOp).left, (node as PyBinOp).right]);
  if (node._type === 'Subscript') {
    const { value, slice } = node as PySubscript;
    const outer = last(getDottedName(value));
    if (outer === 'Literal') return { tag: 'strict_allowlist' };
    if (!WRAPPER_TYPE.test(outer)) return {};
    const args = slice?._type === 'Tuple' ? (slice as PyListOrTuple).elts : slice ? [slice] : [];
    if (outer !== 'Annotated') return all(args.filter((a) => (a as { value?: unknown }).value !== '...'));
    return args.slice(1).some(anchoredPattern) ? { tag: 'strict_allowlist' } : args[0] ? inner(args[0]) : {};
  }
  const name = getDottedName(node);
  if (!name) return {};
  if (NUMERIC_TYPE.test(last(name))) return { tag: 'int_cast' };
  const cls = resolvePythonCallable(graph, file, name).cls;
  if (cls) return cls.bases.some((b) => /Enum$/.test(b)) ? { tag: 'strict_allowlist' } : { cls };
  const alias = graph.modules.get(file)?.topLevelAssigns.get(name)?.value;
  return alias && alias !== node && alias._type !== 'Constant' ? inner(alias) : {};
}

/** The annotation and the default of a parameter, together. */
export function parameterType(graph: PythonProjectGraph, fn: PyFunctionSymbol, param: string): DeclaredType {
  const args = fn.node.args;
  const arg = [...(args.posonlyargs || []), ...(args.args || []), ...(args.kwonlyargs || [])].find((a) => a.arg === param);
  const type = declaredType(graph, fn.file, arg?.annotation);
  return type.tag || !anchoredPattern(fn.paramDefaults[param]) ? type : { tag: 'strict_allowlist' };
}

/** `count = forms.IntegerField()`, `kind: Literal["a", "b"]`, `target: Target`; undefined when the class does not name the field. */
export function declaredField(graph: PythonProjectGraph, cls: PyClassSymbol, field: string, depth = 0): DeclaredType | undefined {
  for (const item of cls.node.body || []) {
    if (item._type === 'AnnAssign' && getDottedName((item as PyAnnAssign).target) === field) {
      const { annotation, value } = item as PyAnnAssign;
      return anchoredPattern(value) ? { tag: 'strict_allowlist' } : declaredType(graph, cls.file, annotation as PyAstNode);
    }
    if (item._type !== 'Assign' || !(item as PyAssign).targets.some((t) => getDottedName(t) === field)) continue;
    const { value } = item as PyAssign;
    const kind = value._type === 'Call' ? last(getDottedName((value as PyCall).func)) : '';
    if (/^(?:Integer|Float|Decimal|Boolean|NullBoolean|Date|DateTime|Time|Duration|UUID)\w*Field$/.test(kind)) return { tag: 'int_cast' };
    if (/(?:Choice|Select|Radio|Slug|PrimaryKeyRelated)\w*Field$/.test(kind) || anchoredPattern(value)) return { tag: 'strict_allowlist' };
    return {};
  }
  for (const base of depth < 4 ? cls.bases : []) {
    const parent = resolvePythonCallable(graph, cls.file, base).cls;
    const found = parent && parent !== cls ? declaredField(graph, parent, field, depth + 1) : undefined;
    if (found) return found;
  }
  return undefined;
}

export function inherits(graph: PythonProjectGraph, cls: PyClassSymbol | undefined, base: RegExp, depth = 0): boolean {
  if (!cls || depth > 4) return false;
  return cls.bases.some((b) => base.test(b) || inherits(graph, resolvePythonCallable(graph, cls.file, b).cls, base, depth + 1));
}

/** What the route itself admits for a parameter: `<int:n>`, `<slug:s>`, `(?P<n>\d+)`. */
export function pathParameterTag(route: PyRouteRecord, param: string): DeclaredType['tag'] {
  const converter = new RegExp(`<([\\w.]+)(?:\\([^)]*\\))?:${param}>`).exec(route.path)?.[1] ?? '';
  if (/^(?:int|float|uuid)$/.test(converter)) return 'int_cast';
  if (converter === 'slug' && route.framework === 'Django') return 'strict_allowlist';
  const group = new RegExp(`\\(\\?P<${param}>(\\[[^\\]]+\\]|\\\\[dw])(?:[+*]|\\{[\\d,]+\\})?\\)`).exec(route.path)?.[1];
  if (group && /^(?:\\d|\[(?:0-9|\\d)\])$/.test(group)) return 'int_cast';
  return group && /^(?:\\w|\[(?!\^)(?:\\[wd-]|[\w-])+\])$/.test(group) ? 'strict_allowlist' : undefined;
}

export interface Dependency {
  fn?: PyFunctionSymbol;
  cls?: PyClassSymbol;
  /** `HTTPBearer()` and its kind hand over the text the caller sent, unchecked. */
  credential?: boolean;
}

/** `Depends(target)` in the default or the annotation of a parameter, also through a named alias. */
export function dependencyOf(graph: PythonProjectGraph, fn: PyFunctionSymbol, param: string): Dependency | null {
  const args = fn.node.args;
  const arg = [...(args.posonlyargs || []), ...(args.args || []), ...(args.kwonlyargs || [])].find((a) => a.arg === param);
  const search = (node: PyAstNode | null | undefined, file: string, depth: number): Dependency | null => {
    let found: Dependency | null = null;
    walkPyAst(node, (n) => {
      if (found) return false;
      if (n._type === 'Call') {
        const call = n as PyCall;
        if (/^(?:Depends|Security)$/.test(last(getDottedName(call.func)))) {
          const target = call.args[0] ?? getKeywordArg(call, 'dependency');
          const name = target?._type === 'Call' ? '' : getDottedName(target);
          // `x: Model = Depends()` names the class in the annotation.
          found = target ? (name ? { ...resolvePythonCallable(graph, file, name), credential: isCredentialScheme(graph, file, name) } : {}) : { cls: declaredType(graph, fn.file, arg?.annotation).cls };
        }
        return false;
      }
      if (n._type !== 'Name' || depth > 2) return;
      const id = (n as unknown as { id: string }).id;
      const mod = graph.modules.get(file);
      const imp = mod?.imports.get(id);
      const home = imp?.resolvedFile ?? file;
      const alias = graph.modules.get(home)?.topLevelAssigns.get(imp?.resolvedSymbol || imp?.importedName || id)?.value;
      if (alias && alias !== node) found = search(alias, home, depth + 1);
      return;
    });
    return found;
  };
  return search(fn.paramDefaults[param], fn.file, 0) ?? search(arg?.annotation, fn.file, 0);
}

function isCredentialScheme(graph: PythonProjectGraph, file: string, name: string): boolean {
  const imp = graph.modules.get(file)?.imports.get(name);
  const value = graph.modules.get(imp?.resolvedFile ?? file)?.topLevelAssigns.get(imp?.resolvedSymbol || imp?.importedName || name)?.value;
  return value?._type === 'Call' && /^(?:OAuth2(?:PasswordBearer|AuthorizationCodeBearer)|HTTPBearer|APIKey(?:Header|Cookie|Query))$/.test(last(getDottedName((value as PyCall).func)));
}

const VERBS = ['get', 'post', 'put', 'patch', 'delete', 'dispatch_request'];

/** Verb methods of class based views with the URL they are mounted on. Only data flow asks: who may call them is judged elsewhere. */
export function classViewRoutes(graph: PythonProjectGraph): PyRouteRecord[] {
  const out: PyRouteRecord[] = [];
  const add = (mod: PyModuleInfo, name: string | null, path: string | null) => {
    const cls = name ? resolvePythonCallable(graph, mod.file, name).cls : undefined;
    if (!cls || !path) return;
    const pathParams = [...path.matchAll(/<(?:[^<>:]+:)?(\w+)>/g)].map((m) => m[1]);
    for (const verb of VERBS) {
      const method = cls.methods.get(verb);
      if (method) out.push({
        framework: 'Flask', methods: [verb.toUpperCase()], path, pathParams, file: method.file, line: method.line, handlerName: method.qualifiedName,
        handlerFile: method.file, handlerFunction: method, handlerClass: cls, decorators: method.decorators, dependencyCallables: [], authMarkers: [],
        hasUnresolvedAuthHelper: false, unresolvedAuthHelperNames: [],
      });
    }
  };
  /** `X.as_view("x")`, directly or through a module variable. */
  const viewClass = (mod: PyModuleInfo, node: PyAstNode | undefined): string | null => {
    const value = node?._type === 'Name' ? mod.topLevelAssigns.get(getDottedName(node)!)?.value : node;
    const name = value?._type === 'Call' ? getDottedName((value as PyCall).func) : null;
    return name?.endsWith('.as_view') ? name.slice(0, -'.as_view'.length) : null;
  };
  for (const mod of graph.modules.values()) {
    if (!mod.parsed.ok || !mod.parsed.ast) continue;
    for (const cls of mod.classes.values()) for (const dec of cls.decorators) {
      if (/\.route$/.test(dec.dottedName)) for (const arg of dec.callNode?.args ?? []) add(mod, cls.name, extractConstString(arg));
    }
    if (/\.add_(?:url_rule|resource)\(/.test(mod.parsed.content)) walkPyAst(mod.parsed.ast as PyModule, (n) => {
      if (n._type !== 'Call') return;
      const call = n as PyCall;
      const kind = last(getDottedName(call.func));
      if (kind === 'add_url_rule') add(mod, viewClass(mod, getKeywordArg(call, 'view_func') || call.args[2]), extractConstString(call.args[0]));
      if (kind === 'add_resource') for (const path of call.args.slice(1)) add(mod, getDottedName(call.args[0]), extractConstString(path));
    });
  }
  return out;
}
