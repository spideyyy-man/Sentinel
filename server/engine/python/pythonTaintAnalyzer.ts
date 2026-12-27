/**
 * Phase 9 — Python Cross-File Taint Engine & Evidence-Backed Vulnerability Rules (A–L).
 *
 * Performs genuine AST-based, inter-procedural, branch-aware taint tracking across
 * Python modules (Flask, Django, FastAPI, and general Python backends).
 *
 * Rules implemented:
 *  A. PY-CMD-INJECTION   — Command Injection (os.system, os.popen, subprocess.*)
 *  B. PY-SQL-INJECTION   — SQL Injection (raw cursor/engine/SQLAlchemy text/Django raw/extra)
 *  C. PY-NOSQL-INJECTION — NoSQL Injection (PyMongo/Motor raw dict/$where queries)
 *  D. PY-SSRF            — Server-Side Request Forgery (requests, httpx, aiohttp, urllib)
 *  E. PY-PATH-TRAVERSAL  — Path Traversal & Arbitrary File Read/Write
 *  F. PY-UNSAFE-DESER    — Unsafe Deserialization (pickle, unsafe yaml.load)
 *  G. PY-CODE-EXEC       — Dynamic Code Execution (eval, exec, compile)
 *  H. PY-SSTI            — Server-Side Template Injection (Jinja2/Flask/Django templates)
 *  I. PY-XSS             — Cross-Site Scripting (mark_safe, Markup, autoescape=False, raw HTML)
 *  J. PY-OPEN-REDIRECT   — Open Redirect (Flask/Django/FastAPI redirect sinks)
 *  K. PY-FILE-UPLOAD     — Insecure File Upload Handling (unsanitized filename / missing allowlist)
 *  L. PY-INSECURE-CONFIG — Insecure Framework & Deployment Configuration
 */

import type { Confidence, Severity, TaintStep, VerificationStatus } from '../../../shared/types';
import { buildCodeEvidence } from '../evidenceHelper';
import { isNotShipped } from '../filePurpose';
import type { RawDetection } from '../layer1ConfigSecrets';
import { getRulePerspectives } from '../threatMappingRegistry';
import {
  type PyLambda,
  codeLines,
  extractConstBool,
  extractConstNumber,
  extractConstString,
  extractTargetIdentifiers,
  getDottedName,
  getKeywordArg,
  getPySnippet,
  walkPyAst,
  type PyAnnAssign,
  type PyAssign,
  type PyAstNode,
  type PyAugAssign,
  type PyAwait,
  type PyBinOp,
  type PyBoolOp,
  type PyCall,
  type PyCompare,
  type PyDict,
  type PyDictComp,
  type PyExprStmt,
  type PyFor,
  type PyFormattedValue,
  type PyIf,
  type PyIfExp,
  type PyJoinedStr,
  type PyListComp,
  type PyListOrTuple,
  type PyMatch,
  type PyName,
  type PyNamedExpr,
  type PyReturn,
  type PySubscript,
  type PyTry,
  type PyUnaryOp,
  type PyWhile,
  type PyWith,
} from './pythonAstParser';
import {
  isMcpEntry,
  resolvePythonCallable,
  servesMcpOverNetwork,
  type PyClassSymbol,
  type PyFunctionSymbol,
  type PyModuleInfo,
  type PyRouteRecord,
  type PythonFrameworkKind,
  type PythonProjectGraph,
} from './pythonModuleGraph';
import { classViewRoutes, declaredField, dependencyOf, inherits, parameterType, pathParameterTag } from './pythonDeclaredTypes';

// ── Taint Model & Bounds ────────────────────────────────────────────────────

export type PySanitizerTag =
  | 'int_cast'
  | 'strict_allowlist'
  | 'shell_quote'
  | 'path_confined'
  | 'path_basename'
  | 'safe_filename'
  | 'html_escape'
  | 'url_allowlist'
  | 'partial_url_netloc_guard'
  | 'url_scheme_guard'
  | 'url_backslash_guard'
  | 'url_leading_slash'
  /** realpath/abspath/resolve applied: a prefix check on the result is meaningful */
  | 'normalized'
  /** verified against an HMAC before use */
  | 'authenticated'
  | 'scalar_coerced'
  | 'no_dotdot'
  | 'not_absolute'
  /** one segment of the request path: it has no separator, though it can still be `..` */
  | 'path_segment';

export interface PyTaintState {
  /** Of a tuple, the taint of each position: `return clause, params` */
  positions?: (PyTaintState | null)[];
  certainty: 'definite' | 'potential';
  sourceLabel: string;
  sourceFile: string;
  sourceLine: number;
  sourceSnippet: string;
  /** True when the tainted value came from a file upload object (`file.filename` / `UploadFile`) */
  isUploadFilename?: boolean;
  /** True when the tainted value represents a structured dict/JSON body (for NoSQL precision) */
  isStructuredDict?: boolean;
  /** True when only a query/scalar fragment was appended to a fixed host URL */
  isFixedHostUrl?: boolean;
  /** True when this tainted string was constructed with a SQL query clause (e.g. SELECT/INSERT/UPDATE/DELETE) */
  hasSqlKeyword?: boolean;
  /** True when this tainted string was built together with HTML markup */
  hasHtml?: boolean;
  sanitizers: Set<PySanitizerTag>;
  /** Of a dict or an object, what each key or attribute holds; null means nothing from outside. */
  fields?: ReadonlyMap<string, PyTaintState | null>;
  /** Of a loop variable over `d.items()`, what each known key of `d` holds. */
  entries?: ReadonlyMap<string, PyTaintState | null>;
  /** An object that is harmless itself: only the attributes in `fields` hold input. */
  bare?: boolean;
  /** Set when the value is an instance of a project class built from or typed around request data. */
  objectClass?: PyClassSymbol;
  /** Fields of that instance that were given a value of the project's own. */
  cleanFields?: Set<string>;
  /** A dict whose keys were checked against a list, though its values were not. */
  safeKeys?: boolean;
  steps: TaintStep[];
  branchCondition?: string;
}

export interface PythonTaintAnalysisResult {
  detections: RawDetection[];
  tracedPayloads: ReadonlyMap<PyCall, PyTaintState>;
  /** `file::line` of SQL calls whose value was sanitised or allowlisted on the way. */
  clearedSql: ReadonlySet<string>;
  crossFileFlowsFollowed: number;
  flowsSkippedDueToBudgets: number;
  findingsSuppressedBySanitizer: number;
  functionsAnalyzed: number;
  requestSourcesSeen: number;
  budgetExhaustionReasons: string[];
  taintDurationMs: number;
}

type Env = Map<string, PyTaintState>;
type State = PyTaintState | null;

/** What the analysis of one function body carries along. */
interface FlowContext {
  framework: PythonFrameworkKind;
  depth: number;
  callStack: Set<string>;
  isRouteEntry: boolean;
  urlSourceVars: Map<string, string>;
  constStrings: Map<string, string>;
  /** Names that hold project functions: `apply(ping, host)`, a decorator's `f`. */
  callables?: Map<string, PyFunctionSymbol[]>;
  /** Parameters that were given the request object itself. */
  requestNames?: ReadonlySet<string>;
  /** Filled by `return` and `yield`. */
  out?: { value: State };
  /** Filled by `raise`, read by the `try` around it. */
  raised?: { value: State };
}

/** One argument of a call: its keyword, `**`, or null for a plain one. */
interface Passed { key: string | null; value: State; node?: PyAstNode }

const MAX_CALL_DEPTH = 10;
const MAX_CROSS_FILE_FLOWS = 400;
// Project-wide statement budget; 25k was exhausted by ordinary mid-sized projects.
const MAX_NODE_VISITS = 500_000;
const MAX_STEPS_PER_TAINT = 12;

const PROPAGATING_CALLS = new Set([
  'split', 'rsplit', 'splitlines', 'partition', 'rpartition', 'title', 'casefold', 'capitalize', 'zfill',
  'ljust', 'rjust', 'removeprefix', 'removesuffix', 'items', 'keys', 'values', 'getlist', 'getvalue', 'getfirst',
  'copy', 'unquote', 'unquote_plus', 'unquote_to_bytes', 'parse_qs', 'parse_qsl', 'urlparse', 'urlsplit', 'urljoin',
  'dict', 'list', 'tuple', 'set', 'sorted', 'reversed', 'next', 'iter', 'enumerate', 'zip', 'urlopen', 'str',
  'search', 'match', 'fullmatch', 'findall', 'finditer', 'group', 'groups', 'groupdict', 'sub',
  'map', 'filter', 'nullcontext', 'splitext', 'parse_multipart', 'communicate',
  'to_dict', 'model_dump', 'model_dump_json', 'model_copy', '_asdict', 'asdict', 'astuple', 'deepcopy', 'OrderedDict', 'defaultdict', 'ChainMap',
  'MultiDict', 'SimpleNamespace', 'deque', 'chain', 'islice', 'reduce', 'popleft', 'get_nowait', 'getall', 'getone', 'json_decode', 'swapcase', 'center',
  'expandtabs', 'translate', 'fsdecode', 'fsencode', 'fspath', 'expanduser', 'expandvars', 'dedent', 'wait_for', 'shield', 'create_task', 'ensure_future', 'result',
]);
/** Of those, the ones that hand back the same keys. */
const KEEPS_KEYS = /^(?:dict|copy|deepcopy|to_dict|model_dump|model_copy|_asdict|asdict|OrderedDict|MultiDict|SimpleNamespace|wait_for|shield|create_task|ensure_future|result|next|iter|reversed|list|sorted|deque)$/;

// ── Sanitizer & Source Recognition Helpers ──────────────────────────────────

function cloneTaint(t: PyTaintState, extraStep?: TaintStep): PyTaintState {
  const steps = extraStep
    ? t.steps.length < MAX_STEPS_PER_TAINT
      ? [...t.steps, extraStep]
      : t.steps
    : [...t.steps];
  return {
    certainty: t.certainty,
    sourceLabel: t.sourceLabel,
    sourceFile: t.sourceFile,
    sourceLine: t.sourceLine,
    sourceSnippet: t.sourceSnippet,
    isUploadFilename: t.isUploadFilename,
    isStructuredDict: t.isStructuredDict,
    isFixedHostUrl: t.isFixedHostUrl,
    hasSqlKeyword: t.hasSqlKeyword,
    hasHtml: t.hasHtml,
    objectClass: t.objectClass,
    cleanFields: t.cleanFields,
    safeKeys: t.safeKeys,
    positions: t.positions,
    fields: t.fields,
    bare: t.bare,
    sanitizers: new Set(t.sanitizers),
    steps,
    branchCondition: t.branchCondition,
  };
}

function withSanitizer(t: PyTaintState, tag: PySanitizerTag): PyTaintState {
  const copy = cloneTaint(t);
  copy.sanitizers.add(tag);
  return copy;
}

/** A number or a listed value is also a plain file name, a safe word in a shell and text without markup. */
function holds(t: PyTaintState, tag: PySanitizerTag): boolean {
  return t.sanitizers.has(tag) || ((t.sanitizers.has('strict_allowlist') || t.sanitizers.has('int_cast')) &&
    /^(?:strict_allowlist|path_basename|path_confined|safe_filename|scalar_coerced|html_escape|shell_quote|url_allowlist)$/.test(tag));
}

function mergeTaint(a: PyTaintState | null, b: PyTaintState | null): PyTaintState | null {
  if (!a) return b;
  if (!b) return a;
  // Prefer definite over potential, and keep intersection of sanitizers (only safe if sanitized on ALL paths!)
  const primary = a.certainty === 'definite' ? a : b;
  const merged = cloneTaint(primary);
  merged.sanitizers = new Set([...a.sanitizers, ...b.sanitizers].filter((tag) => holds(a, tag) && holds(b, tag)));
  merged.positions = a.positions?.length === b.positions?.length ? a.positions?.map((p, i) => mergeTaint(p, b.positions![i])) : undefined;
  merged.fields = a.fields && b.fields && new Map([...new Set([...a.fields.keys(), ...b.fields.keys()])].map((k) => [k, mergeTaint(a.fields!.get(k) ?? null, b.fields!.get(k) ?? null)]));
  merged.bare = a.bare && b.bare;
  merged.isFixedHostUrl = a.isFixedHostUrl && b.isFixedHostUrl;
  merged.safeKeys = a.safeKeys && b.safeKeys;
  merged.cleanFields = a.cleanFields && b.cleanFields && new Set([...a.cleanFields].filter((f) => b.cleanFields!.has(f)));
  if (a.isUploadFilename || b.isUploadFilename) merged.isUploadFilename = true;
  if (a.isStructuredDict || b.isStructuredDict) merged.isStructuredDict = true;
  if (a.hasSqlKeyword || b.hasSqlKeyword) merged.hasSqlKeyword = true;
  if (a.hasHtml || b.hasHtml) merged.hasHtml = true;
  return merged;
}

/** Text or a plain list made from a container: its keys and positions are gone. */
function flat(t: State): State {
  return t && (t.fields || t.positions) ? { ...t, fields: undefined, positions: undefined } : t;
}

/** The value as such; an object is only as harmful as the attribute somebody reads. */
const valueOf = (t: State): State => (t?.bare ? null : t);

/** A dict or an object whose keys are all known. */
function keyed(fields: ReadonlyMap<string, State>): State {
  const all = [...fields.values()].reduce<State>((acc, t) => mergeTaint(acc, t), null);
  return all && { ...cloneTaint(all), positions: undefined, objectClass: undefined, cleanFields: undefined, bare: undefined, fields };
}

/** `value.name()` as if it stood in the source. */
const methodCall = (value: PyAstNode, attr: string): PyAstNode =>
  ({ _type: 'Call', func: { _type: 'Attribute', value, attr, lineno: value.lineno }, args: [], keywords: [], lineno: value.lineno }) as unknown as PyAstNode;

/** The number in `a[1]` and `a[-1]`. */
function constIndex(node: PyAstNode | null | undefined): number | null {
  if (node?._type === 'UnaryOp' && (node as PyUnaryOp).op === 'USub') {
    const n = extractConstNumber((node as PyUnaryOp).operand);
    return n === null ? null : -n;
  }
  return extractConstNumber(node);
}

/** Names a format text asks for: `{host}`, `%(host)s`. */
const placeholders = (text: string): string[] => [...text.matchAll(/\{(\w+)[^{}]*\}|%\((\w+)\)/g)].map((m) => m[1] ?? m[2]);

/** `d["host"]` and `d.get("host")` under the name the environment keeps them by; else the dotted name. */
function guardedName(node: PyAstNode | undefined): string | null {
  const call = node?._type === 'Call' ? (node as PyCall) : undefined;
  // `order.upper() not in ("ASC", "DESC")` tests `order`.
  if (call?.func._type === 'Attribute' && !call.args.length && /^(?:upper|lower|casefold|strip)$/.test((call.func as { attr?: string }).attr || '')) return guardedName((call.func as unknown as { value: PyAstNode }).value);
  const read = call?.func._type === 'Attribute' && (call.func as { attr?: string }).attr === 'get'
    ? { value: (call.func as unknown as { value: PyAstNode }).value, slice: call.args[0] }
    : node?._type === 'Subscript' ? (node as PySubscript) : null;
  const key = extractConstString(read?.slice);
  const base = read && key ? getDottedName(read.value) : null;
  return base ? `${base}[${key}]` : getDottedName(node);
}

function cloneEnv(env: Map<string, PyTaintState>): Map<string, PyTaintState> {
  const out = new Map<string, PyTaintState>();
  for (const [k, v] of env.entries()) {
    out.set(k, cloneTaint(v));
  }
  return out;
}

function mergeEnvs(
  base: Map<string, PyTaintState>,
  branchA: Map<string, PyTaintState>,
  branchB: Map<string, PyTaintState>,
): Map<string, PyTaintState> {
  const keys = new Set<string>([...branchA.keys(), ...branchB.keys()]);
  const out = new Map<string, PyTaintState>();
  for (const k of keys) {
    const a = branchA.get(k) || null;
    const b = branchB.get(k) || null;
    if (a && b) {
      const m = mergeTaint(a, b);
      if (m) out.set(k, m);
    } else if (a || b) {
      const only = cloneTaint((a || b)!);
      // Tainted on one branch only -> mark as potential unless already tainted before branch
      if (!base.has(k)) {
        only.certainty = 'potential';
      }
      out.set(k, only);
    }
  }
  return out;
}

function makeSourceTaint(
  label: string,
  file: string,
  line: number,
  lines: string[],
  opts?: { certainty?: 'definite' | 'potential'; isUploadFilename?: boolean; isStructuredDict?: boolean },
): PyTaintState {
  const snippet = getPySnippet(lines, line);
  return {
    certainty: opts?.certainty || 'definite',
    sourceLabel: label,
    sourceFile: file,
    sourceLine: line,
    sourceSnippet: snippet,
    isUploadFilename: opts?.isUploadFilename,
    isStructuredDict: opts?.isStructuredDict,
    sanitizers: new Set(),
    steps: [
      {
        role: 'source',
        label,
        file,
        line,
        snippet,
      },
    ],
  };
}

function isBranchTerminating(stmts: PyAstNode[]): boolean {
  if (!stmts || stmts.length === 0) return false;
  const last = stmts[stmts.length - 1];
  if (last._type === 'Expr') {
    const value = (last as PyExprStmt).value;
    if (value._type === 'Call' && /^(?:(?:flask\.)?abort|sys\.exit)$/.test(getDottedName((value as PyCall).func) || '')) return true;
  }
  return last._type === 'Return' || last._type === 'Raise' || last._type === 'Continue' || last._type === 'Break';
}

function isSqlStringLiteral(s: string): boolean {
  return /\b(?:SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE|ALTER\s+TABLE|CREATE\s+TABLE|UNION\s+SELECT|WHERE|ORDER\s+BY|GROUP\s+BY|HAVING|VALUES\s*\()/i.test(
    s,
  );
}

function looksLikeHtmlTemplate(s: string): boolean {
  return /<\s*(?:!doctype|html|head|title|body|div|span|p|pre|br|hr|b|i|em|strong|center|h[1-6]|script|a|img|table|tr|th|td|ul|ol|li|form|input|button|label|iframe|svg|style)\b/i.test(s);
}

// `if not all(ch in "0123456789+-(). " for ch in text): return` above an `eval`: without a letter, a quote or a bracket nothing can be called.
function onlyArithmetic(lines: string[], line: number, name: string | null): boolean {
  if (!name) return false;
  const above = lines.slice(Math.max(0, line - 25), line - 1).join('\n');
  const guard = new RegExp(`\\bif\\s+not\\s+all\\(\\s*(\\w+)\\s+in\\s+(\\w+|(["'])[^\\n]*?\\3)\\s+for\\s+\\1\\s+in\\s+${name.replace(/\./g, '\\.')}\\s*\\)\\s*:\\s*(?:return|raise)\\b`).exec(above);
  if (!guard || new RegExp(`^\\s*${name}\\s*=(?!=)`, 'm').test(above.slice(guard.index))) return false;
  const literal = /^['"]/.test(guard[2]) ? guard[2] : new RegExp(`\\b${guard[2]}\\s*=\\s*(?:(?:frozen)?set\\(\\s*)?((["'])[^\\n]*?\\2)\\s*\\)?\\s*$`, 'm').exec(lines.join('\n'))?.[1];
  return !!literal && !/[\p{L}_'"[\]\\]/u.test(literal.slice(1, -1));
}

/** Classes that serve HTTP themselves (`http.server`, Tornado): their `self.*` request attributes are input. */
function isRequestHandlerClass(mod: PyModuleInfo, className: string | undefined): boolean {
  if (!className) return false;
  const cls = mod.classes.get(className);
  if (!cls) return false;
  return (
    cls.bases.some((b) => /RequestHandler$/.test(b)) ||
    Array.from(cls.methods.keys()).some((m) => /^do_[A-Z]+$/.test(m))
  );
}

/** Class-based views read `self.request.*`, others `flask.request.*` or Chalice's `app.current_request.*`; treat all as `request.*`. */
function requestName(node: PyAstNode | null | undefined, mod?: PyModuleInfo, given?: ReadonlySet<string>): string {
  let dotted = getDottedName(node) || '';
  const head = dotted.split('.')[0];
  // `from flask import request as req`, or a parameter that was handed the request.
  if (head !== dotted && (given?.has(head) || mod?.imports.get(head)?.importedName === 'request')) dotted = `request${dotted.slice(head.length)}`;
  const name = dotted
    .replace(/^(?:flask|bottle|quart|connexion|sanic)\.(?=request\.)/, '')
    .replace(/^\w+\.current_request\.(?=(?:json_body|raw_body|query_params|headers|uri_params)\b)/, 'request.');
  return name.replace(/^self\.(?=request\.(?:GET|POST|COOKIES|META|FILES|data|query_params|query|match_info|args|form|json|headers|cookies)\b)/, '');
}

interface WrapperSink { index: number; ruleId: string; family: string; category: string; cwe: string; severity: Severity; fix: string }

const RELATIVE_URL_PREFIX = /^\/[^/\\]/;
/** The same in a format string, where the first placeholder may bring its own slash. */
const RELATIVE_URL_FORMAT = /^\/[^/\\%{]/;
/** Text of a URL up to its path, with `X` for each value put in: enough to see that the host is fixed. */
function urlText(node: PyAstNode | undefined): string {
  if (node?._type !== 'JoinedStr') return extractConstString(node) ?? '';
  return ((node as PyJoinedStr).values || []).map((v) => extractConstString(v) ?? 'X').join('');
}
/** `re.sub(r'[^\w.-]', '_', x)` leaves only the characters it names. */
function cleanedBy(pattern: string, replacement: string | null): PySanitizerTag[] {
  if (replacement === null || /[\/\\<>"'&;|$`]/.test(replacement)) return [];
  const kept = /^\\W[+*]?$/.test(pattern) ? '\\w' : /^\[\^((?:\\[wds.\- ]|[^\\\]])+)\][+*]?$/.exec(pattern)?.[1];
  if (!kept || /[/<>"'&;|$`:]/.test(kept)) return [];
  return /\\s| /.test(kept) ? ['path_basename', 'html_escape'] : ['strict_allowlist'];
}
/** `^([a-z0-9_]+)`: whatever this matches is made of letters, digits, dots and dashes. */
function matchesPlainText(pattern: string): boolean {
  const parts = pattern.replace(/\(\?P<\w+>|\(\?:|[()^$|]|\{\d*,?\d*\}|[*+?]/g, '');
  return parts !== '' && /^(?:\\[wdbAZ.-]|\[(?!\^)(?:\\[wd.-]|[\w.-])+\]|[\w-])+$/.test(parts);
}
const NUMERIC_ONLY_FORMAT = /^(?:[^%]|%%|%[-+ #0-9.]*[dif])*$/;
const GRAPHQL_MODULES = /^(?:graphene|strawberry|ariadne)/;

// ── Guard & Validation Narrowing ────────────────────────────────────────────

interface GuardEffect {
  varName: string;
  tag: PySanitizerTag;
  /** True if the guard enforces safety when condition is TRUE (e.g. `if x in ALLOWED:`),
   *  False if condition is FALSE/negated (e.g. `if x not in ALLOWED: raise/return`) */
  positiveBranchSafe: boolean;
}

/** Allowlisted, numeric, or proven to have no scheme, host or backslash. */
function isGuardedRedirect(t: PyTaintState): boolean {
  const s = t.sanitizers;
  return s.has('url_allowlist') || s.has('strict_allowlist') || s.has('int_cast') ||
    (s.has('partial_url_netloc_guard') && s.has('url_scheme_guard') && (s.has('url_backslash_guard') || s.has('url_leading_slash')));
}

function inspectGuardCondition(test: PyAstNode, isConstantCollection: (node: PyAstNode) => boolean = () => false): GuardEffect[] {
  const effects: GuardEffect[] = [];
  const inspect = (node: PyAstNode) => inspectGuardCondition(node, isConstantCollection);

  if (test._type === 'Compare') {
    const cmp = test as PyCompare;
    const leftName = guardedName(cmp.left);
    const op0 = cmp.ops?.[0];
    if (op0 === 'In' || op0 === 'NotIn') {
      const rightNode = cmp.comparators?.[0];
      const rightName = getDottedName(rightNode) || '';
      const isAllowlistRight =
        rightNode?._type === 'Set' ||
        rightNode?._type === 'List' ||
        rightNode?._type === 'Tuple' ||
        rightNode?._type === 'Dict' ||
        (rightNode !== undefined && isConstantCollection(rightNode)) ||
        /(?:ALLOW|VALID|SAFE|PERMIT|WHITELIST|SUPPORTED|COMMANDS|HOSTS|DOMAINS|EXT|ROLES|TYPES)/i.test(rightName);
      if (leftName && isAllowlistRight) {
        const tag: PySanitizerTag = /(?:HOST|DOMAIN|URL|ORIGIN)/i.test(rightName + '.' + leftName)
          ? 'url_allowlist'
          : 'strict_allowlist';
        // Handle `urlparse(url).hostname in ALLOWED_HOSTS`
        if (cmp.left._type === 'Attribute') {
          const base = (cmp.left as { value: PyAstNode; attr: string });
          if ((base.attr === 'hostname' || base.attr === 'netloc') && base.value._type === 'Call') {
            const innerCall = base.value as PyCall;
            const innerArg = getDottedName(innerCall.args[0]);
            if (innerArg) {
              effects.push({ varName: innerArg, tag: 'url_allowlist', positiveBranchSafe: op0 === 'In' });
            }
          }
          // `parsed.hostname in ALLOWED_HOSTS` -> also record `parsed`
          const objBase = getDottedName(base.value);
          if (objBase && (base.attr === 'hostname' || base.attr === 'netloc')) {
            effects.push({ varName: objBase, tag: 'url_allowlist', positiveBranchSafe: op0 === 'In' });
          }
        }
        effects.push({ varName: leftName, tag, positiveBranchSafe: op0 === 'In' });
      }
      // Check `'\\' in url` / `'\\' not in url` backslash rejection guard
      const leftLit = extractConstString(cmp.left);
      const rightVarName = getDottedName(cmp.comparators?.[0]);
      // `root in path.parents` holds for what lies below `root`.
      if (rightVarName?.endsWith('.parents')) effects.push({ varName: rightVarName.slice(0, -8), tag: 'path_confined', positiveBranchSafe: op0 === 'In' });
      if (leftLit === '..' && rightVarName) effects.push({ varName: rightVarName, tag: 'no_dotdot', positiveBranchSafe: op0 === 'NotIn' });
      if (leftLit === '\\' && rightVarName) {
        effects.push({
          varName: rightVarName,
          tag: 'url_backslash_guard',
          positiveBranchSafe: op0 === 'NotIn',
        });
      }
    }
    // Check `urlsplit(url).netloc == ''` / `!= ''` and `urlparse(url).scheme == ''` / `!= ''`
    if ((op0 === 'Eq' || op0 === 'NotEq') && cmp.left._type === 'Attribute') {
      const rightLit = extractConstString(cmp.comparators?.[0]);
      if (rightLit === '') {
        const attrNode = cmp.left as { value: PyAstNode; attr: string };
        const attrName = attrNode.attr;
        if (attrName === 'netloc' || attrName === 'scheme') {
          const tag: PySanitizerTag = attrName === 'netloc' ? 'partial_url_netloc_guard' : 'url_scheme_guard';
          const positiveBranchSafe = op0 === 'Eq';
          if (attrNode.value._type === 'Call') {
            const innerCall = attrNode.value as PyCall;
            const innerShort = (getDottedName(innerCall.func) || '').split('.').pop() || '';
            if (innerShort === 'urlsplit' || innerShort === 'urlparse') {
              const targetVar = getDottedName(innerCall.args[0]);
              if (targetVar) effects.push({ varName: targetVar, tag, positiveBranchSafe });
            }
          } else {
            const objBase = getDottedName(attrNode.value);
            if (objBase) effects.push({ varName: objBase, tag, positiveBranchSafe });
          }
        }
      }
    }
    // `type(port) is not int`
    if (/^(?:Is|IsNot|Eq|NotEq)$/.test(op0 || '') && cmp.left._type === 'Call' && getDottedName((cmp.left as PyCall).func) === 'type' && /^(?:int|float|bool)$/.test(getDottedName(cmp.comparators?.[0]) || '')) {
      const varName = guardedName((cmp.left as PyCall).args[0]);
      if (varName) effects.push({ varName, tag: 'int_cast', positiveBranchSafe: op0 === 'Is' || op0 === 'Eq' });
    }
    // Check `os.path.commonpath([BASE, target]) == BASE`
    if (cmp.left._type === 'Call' && (op0 === 'Eq' || op0 === 'NotEq')) {
      const call = cmp.left as PyCall;
      const fnName = getDottedName(call.func) || '';
      if (fnName.endsWith('commonpath') && call.args[0]?._type === 'List') {
        const elts = (call.args[0] as PyListOrTuple).elts || [];
        for (const e of elts) {
          const n = getDottedName(e);
          if (n) effects.push({ varName: n, tag: 'path_confined', positiveBranchSafe: op0 === 'Eq' });
        }
      }
    }
  } else if (test._type === 'Attribute') {
    // `if parsed.netloc:` / `if parsed.scheme:` — the false branch has neither.
    const { value, attr } = test as unknown as { value: PyAstNode; attr: string };
    const base = getDottedName(value);
    if (base && (attr === 'netloc' || attr === 'scheme')) {
      effects.push({ varName: base, tag: attr === 'netloc' ? 'partial_url_netloc_guard' : 'url_scheme_guard', positiveBranchSafe: false });
    }
  } else if (test._type === 'UnaryOp' && (test as PyUnaryOp).op === 'Not') {
    const inner = inspect((test as PyUnaryOp).operand);
    for (const eff of inner) {
      effects.push({ ...eff, positiveBranchSafe: !eff.positiveBranchSafe });
    }
  } else if (test._type === 'Call') {
    const call = test as PyCall;
    const dotted = getDottedName(call.func) || '';
    const short = dotted.split('.').pop() || '';
    // `resolved.startswith(BASE_DIR)` or `resolved.is_relative_to(BASE_DIR)`
    if (short === 'startswith' || short === 'is_relative_to') {
      const parts = dotted.split('.');
      if (parts.length >= 2) {
        const target = parts.slice(0, -1).join('.');
        const arg0 = call.args[0];
        const argStr = extractConstString(arg0);
        // A bare `/` also admits `//evil.example`.
        if (argStr === '/') {
          effects.push({ varName: target, tag: 'url_leading_slash', positiveBranchSafe: true });
          effects.push({ varName: target, tag: 'not_absolute', positiveBranchSafe: false });
          return effects;
        }
        // Scheme, host and a slash: the rest can no longer change where the URL points.
        if (/^https?:\/\/[^/?#]+\//.test(urlText(arg0))) effects.push({ varName: target, tag: 'url_allowlist', positiveBranchSafe: true });
        if (argStr && argStr.startsWith('/') && !argStr.startsWith('//')) {
          effects.push({ varName: target, tag: 'url_allowlist', positiveBranchSafe: true });
          // The same test confines a path that was normalised first.
          effects.push({ varName: target, tag: 'path_confined', positiveBranchSafe: true });
        } else {
          effects.push({ varName: target, tag: 'path_confined', positiveBranchSafe: true });
        }
      }
    }
    // A JSON value that is a number carries no text.
    const tested = dotted === 'isinstance' ? guardedName(call.args[0]) : null;
    if (tested && /^(?:int|float|bool)$/.test(getDottedName(call.args[1]) || '')) effects.push({ varName: tested, tag: 'int_cast', positiveBranchSafe: true });
    if (dotted === 'os.path.isabs' && getDottedName(call.args[0])) {
      effects.push({ varName: getDottedName(call.args[0])!, tag: 'not_absolute', positiveBranchSafe: false });
    }
    // `re.fullmatch(...)` / `re.match(r'^[...]+$', x)`
    if (dotted === 're.fullmatch' || dotted === 're.match' || short === 'fullmatch' || short === 'match') {
      const given = call.args.length >= 2 ? call.args[1] : call.args[0];
      // `re.fullmatch(p, name or "")` tests the name.
      const either = given?._type === 'BoolOp' && (given as PyBoolOp).op === 'Or' ? (given as PyBoolOp).values : null;
      const whole = either?.length === 2 && extractConstString(either[1]) === '' ? either[0] : given;
      // `TAG.fullmatch("v" + version)` tests the version with it.
      const targetArg = whole?._type === 'BinOp' && extractConstString((whole as PyBinOp).left) !== null ? (whole as PyBinOp).right : whole;
      const patStr = call.args.length >= 2 ? extractConstString(call.args[0]) : null;
      const varName = getDottedName(targetArg);
      // A pattern that admits any character validates nothing.
      const isStrictRegex =
        !/(?:^|[^\\])\.[*+]|\[\^/.test(patStr || '') &&
        (short === 'fullmatch' || !patStr || (patStr.startsWith('^') && patStr.endsWith('$')));
      if (varName && isStrictRegex) {
        effects.push({ varName, tag: 'strict_allowlist', positiveBranchSafe: true });
      }
      // `^/[a-z]`: one slash and a letter, so neither `//host` nor `javascript:`.
      if (varName && /^\^\/\[(?!\^)[\w-]+\]/.test(patStr || '')) effects.push({ varName, tag: 'url_allowlist', positiveBranchSafe: true });
    }
    // `url_has_allowed_host_and_scheme(next_url, ...)` / `is_safe_url(next_url)`
    if (/^_*(?:url_has_allowed_host_and_scheme|is_safe_(?:redirect_)?url|is_(?:safe|valid)_redirect|is_allowed_url|validate_url)$/.test(short)) {
      const varName = getDottedName(call.args[0]);
      if (varName) {
        effects.push({ varName, tag: 'url_allowlist', positiveBranchSafe: true });
      }
    }
    // `x.isalnum()` / `x.isdigit()` / `x.isnumeric()`
    if (short === 'isalnum' || short === 'isdigit' || short === 'isnumeric' || short === 'isdecimal') {
      const parts = dotted.split('.');
      if (parts.length >= 2) {
        effects.push({ varName: parts.slice(0, -1).join('.'), tag: 'strict_allowlist', positiveBranchSafe: true });
      }
    }
  } else if (test._type === 'BoolOp' && (test as PyBoolOp).op === 'And') {
    for (const v of (test as PyBoolOp).values || []) {
      // In `A and B`, positive-branch effects from all operands hold in the then-branch
      for (const eff of inspect(v)) {
        if (eff.positiveBranchSafe) effects.push(eff);
      }
    }
    // `if lang and lang not in LANGS: raise`: what goes on is empty or listed.
    const [first, second, ...more] = (test as PyBoolOp).values || [];
    const name = more.length ? null : guardedName(first);
    if (name && second) effects.push(...inspect(second).filter((e) => !e.positiveBranchSafe && e.varName === name));
  } else if (test._type === 'BoolOp' && (test as PyBoolOp).op === 'Or') {
    // `c.isalnum() or c in "-_"`: either way the value is one of the listed ones.
    const sides = ((test as PyBoolOp).values || []).map((v) => inspect(v).filter((e) => e.positiveBranchSafe && e.tag === 'strict_allowlist').map((e) => e.varName));
    for (const varName of new Set(sides[0])) if (sides.every((s) => s.includes(varName))) effects.push({ varName, tag: 'strict_allowlist', positiveBranchSafe: true });
    // De Morgan: when `A or B` is FALSE (else branch), BOTH A and B are false
    for (const v of (test as PyBoolOp).values || []) {
      for (const eff of inspect(v)) {
        if (!eff.positiveBranchSafe) effects.push(eff);
      }
    }
  }

  return effects;
}

/** The variable a chain of attributes and subscripts starts from. */
function pathRoot(node: PyAstNode | undefined): string | null {
  while (node?._type === 'Subscript' || node?._type === 'Attribute') node = (node as unknown as { value: PyAstNode }).value;
  return getDottedName(node);
}

function applyGuardEffects(
  env: Map<string, PyTaintState>,
  effects: GuardEffect[],
  isPositiveBranch: boolean,
): void {
  for (const eff of effects) {
    if (eff.positiveBranchSafe !== isPositiveBranch) continue;
    const existing = env.get(eff.varName);
    // A prefix check on a path that still contains `..` or symlinks confines nothing.
    if (eff.tag === 'path_confined' && !existing?.sanitizers.has('normalized')) continue;
    if (existing) {
      let narrowed = withSanitizer(existing, eff.tag);
      // No parent steps and not absolute: the name cannot leave the directory it is joined to.
      if (narrowed.sanitizers.has('no_dotdot') && narrowed.sanitizers.has('not_absolute')) narrowed = withSanitizer(narrowed, 'path_confined');
      env.set(eff.varName, narrowed);
    }
    // Also apply to aliased base variable if e.g. `parsed` was derived from `url`
    for (const [k, t] of env.entries()) {
      if (k === eff.varName) continue;
      if (eff.tag === 'url_allowlist' && t.steps.some((s) => s.label.includes(eff.varName))) {
        env.set(k, withSanitizer(t, eff.tag));
      }
    }
  }
}

// ── Main Taint Analyzer Class ───────────────────────────────────────────────

class PythonTaintSession {
  readonly graph: PythonProjectGraph;
  readonly detections: RawDetection[] = [];
  readonly seenEmissionKeys = new Set<string>();
  readonly analyzedFunctions = new Set<string>();
  readonly budgetExhaustionReasons = new Set<string>();
  private readonly wrappers = new Map<string, WrapperSink | null>();
  /** Tracks local path variables that received uploaded file bytes via `<upload>.save(path_var)` */
  readonly uploadedContentPaths = new Set<string>();

  /** Tainted first argument of every call seen, for analyzers with their own sink models. */
  readonly tracedPayloads = new Map<PyCall, PyTaintState>();
  readonly clearedSql = new Set<string>();
  /** `file::name` of module-level containers and globals that a function filled with untrusted data. */
  private readonly moduleState = new Map<string, PyTaintState>();
  crossFileFlowsFollowed = 0;
  requestSourcesSeen = 0;
  flowsSkippedDueToBudgets = 0;
  findingsSuppressedBySanitizer = 0;
  nodeVisits = 0;

  constructor(graph: PythonProjectGraph) {
    this.graph = graph;
  }

  private resolveImportedModuleName(mod: PyModuleInfo, dotted: string): string {
    const parts = dotted.split('.');
    const imp = mod.imports.get(parts[0]);
    // `import urllib.parse, urllib.request` binds `urllib`; the dotted name is already fully qualified.
    if (!imp || (!imp.importedName && imp.rawModule.startsWith(`${parts[0]}.`))) return dotted;
    if (imp.importedName) {
      const fullBase = imp.rawModule ? `${imp.rawModule}.${imp.importedName}` : imp.importedName;
      return parts.length > 1 ? `${fullBase}.${parts.slice(1).join('.')}` : fullBase;
    }
    return parts.length > 1 ? `${imp.rawModule}.${parts.slice(1).join('.')}` : imp.rawModule;
  }

  /** Python 2 `file(path)` is `open(path)`. */
  private isBuiltinOpen(name: string, mod: PyModuleInfo): boolean {
    return name === 'open' || (name === 'file' && !mod.imports.has(name) && !resolvePythonCallable(this.graph, mod.file, name).fn);
  }

  /** `session.mount(prefix, Adapter())` with a project adapter that looks at the address it connects to. */
  private checksAddresses(name: string, mod: PyModuleInfo, fn: PyFunctionSymbol): boolean {
    let checked = false;
    walkPyAst(fn.node, (n) => {
      if (n._type !== 'Call' || getDottedName((n as PyCall).func) !== `${name}.mount`) return;
      const adapter = (n as PyCall).args[1];
      const cls = adapter?._type === 'Call' ? getDottedName((adapter as PyCall).func) : adapter && this.localTypesOf(fn).get(getDottedName(adapter) || '');
      const home = cls ? resolvePythonCallable(this.graph, mod.file, cls).cls?.file : undefined;
      if (home && /\bipaddress\b|\bis_(?:private|global|loopback)\b/.test(this.graph.modules.get(home)?.parsed.content || '')) checked = true;
    });
    return checked;
  }

  private handlerFieldsCache?: { all: Set<string>; input: Set<string> };

  /** Attributes of the project's `http.server` handlers, and those filled from the request. */
  private handlerFields(): { all: Set<string>; input: Set<string> } {
    if (this.handlerFieldsCache) return this.handlerFieldsCache;
    const found = { all: new Set<string>(), input: new Set<string>() };
    for (const mod of this.graph.modules.values()) for (const cls of mod.classes.values()) {
      if (!cls.bases.some((b) => /HTTPRequestHandler$/.test(b))) continue;
      for (const known of ['path', 'headers', 'rfile', 'wfile', 'server', 'command', 'client_address', ...cls.classAttributes.keys(), ...cls.methods.keys()]) found.all.add(known);
      for (const method of cls.methods.values()) {
        const local = new Set<string>();
        walkPyAst(method.node, (n) => {
          if (n._type !== 'Assign') return;
          let read = false;
          walkPyAst((n as PyAssign).value, (v) => {
            const d = getDottedName(v) || '';
            if (/^self\.(?:path|headers|rfile)\b/.test(d) || (v._type === 'Name' && local.has(d))) read = true;
          });
          for (const target of (n as PyAssign).targets || []) {
            const d = getDottedName(target) || '';
            if (d.startsWith('self.')) {
              found.all.add(d.slice(5));
              if (read && !/^self\.(?:path|headers|rfile)$/.test(d)) found.input.add(d.slice(5));
            } else if (read) for (const name of extractTargetIdentifiers(target)) local.add(name);
          }
        });
      }
    }
    return (this.handlerFieldsCache = found);
  }

  /** `def run(self, handler): handler.params["q"]`: a parameter only used the way the project's HTTP handler can be used. */
  private handlerParamEnv(fn: PyFunctionSymbol, mod: PyModuleInfo): Map<string, PyTaintState> | null {
    const { all, input } = this.handlerFields();
    if (input.size === 0) return null;
    const env = new Map<string, PyTaintState>();
    for (const param of fn.params) {
      if (param === 'self' || param === 'cls' || fn.paramAnnotations[param]) continue;
      const read = new Set<string>();
      walkPyAst(fn.node, (n) => {
        const d = n._type === 'Attribute' ? getDottedName(n) || '' : '';
        if (d.startsWith(`${param}.`)) read.add(d.split('.')[1]);
      });
      if (![...read].every((f) => all.has(f))) continue;
      for (const field of read) if (input.has(field)) {
        env.set(`${param}.${field}`, makeSourceTaint(`HTTP request field \`${param}.${field}\``, mod.file, fn.line, mod.parsed.lines, { certainty: 'potential' }));
      }
    }
    return env.size > 0 ? env : null;
  }

  /** `curl <url>` in a command line sends a request like any HTTP client. */
  private checkCommandFetch(node: PyAstNode | undefined, taint: PyTaintState, sinkLabel: string, mod: PyModuleInfo, line: number, fw: PythonFrameworkKind): void {
    if (taint.isFixedHostUrl || ['url_allowlist', 'strict_allowlist', 'int_cast'].some((tag) => taint.sanitizers.has(tag as PySanitizerTag))) return;
    let text = '';
    const visit = (n: PyAstNode | undefined): void => {
      if (n?._type === 'JoinedStr') text += urlText(n);
      else if (n?._type === 'BinOp' && (n as PyBinOp).op === 'Add') { visit((n as PyBinOp).left); visit((n as PyBinOp).right); }
      else if (n?._type === 'BinOp' && (n as PyBinOp).op === 'Mod') text += (extractConstString((n as PyBinOp).left) ?? '').replace(/%s/g, 'X');
      else if (n?._type === 'Call' && (n as PyCall).func._type === 'Attribute' && ((n as PyCall).func as { attr?: string }).attr === 'format') {
        text += (extractConstString(((n as PyCall).func as unknown as { value: PyAstNode }).value) ?? '').replace(/\{[^{}]*\}/g, 'X');
      } else if (n?._type === 'List') for (const e of (n as PyListOrTuple).elts) text += `${extractConstString(e) ?? 'X'} `;
      else text += n ? extractConstString(n) ?? 'X' : '';
    };
    visit(node);
    if (!/(?:^|[\s/;&|])(?:curl|wget)\s+(?:-\S+\s+)*['"]?(?:https?:\/\/)?X(?!\/)/.test(text)) return;
    this.emitSink('PY-SSRF', 'ssrf', 'Server-Side Request Forgery (SSRF)', 'CWE-918', 'High', `${sinkLabel} running curl or wget`, taint, mod, line, fw, 'Allowlist the destination hosts.');
  }

  /** A function that hands one of its parameters, untouched, to a sink is itself a sink at every call. */
  private sinkWrapper(fn: PyFunctionSymbol): WrapperSink | null {
    let found = this.wrappers.get(fn.id);
    if (found !== undefined) return found;
    found = null;
    const mod = this.graph.modules.get(fn.file);
    const params = fn.params.filter((p) => p !== 'self' && p !== 'cls');
    const rebound = new Set<string>();
    walkPyAst(fn.node, (n) => {
      if (n._type === 'Assign') for (const t of (n as PyAssign).targets || []) for (const name of extractTargetIdentifiers(t)) rebound.add(name);
    });
    const at = (node: PyAstNode | undefined) => {
      const name = node?._type === 'Name' ? (node as PyName).id : '';
      return rebound.has(name) ? -1 : params.indexOf(name);
    };
    walkPyAst(fn.node, (n) => {
      if (found || n._type !== 'Call' || !mod) return;
      const call = n as PyCall;
      const d = this.resolveImportedModuleName(mod, getDottedName(call.func) || '');
      let arg = call.args[0];
      if (/^os\.(?:system|popen)$/.test(d) || (/^subprocess\./.test(d) && extractConstBool(getKeywordArg(call, 'shell')) === true)) {
        if (at(arg) >= 0) found = { index: at(arg), ruleId: 'PY-CMD-INJECTION', family: 'command-injection', category: 'Command Injection', cwe: 'CWE-78', severity: 'Critical', fix: 'Pass an argument list without a shell.' };
      } else if (/\.(?:execute|executemany|executescript)$/.test(d)) {
        if (arg?._type === 'Call' && /(?:^|\.)text$/.test(getDottedName((arg as PyCall).func) || '')) arg = (arg as PyCall).args[0];
        // `Pipeline().execute(ctx)` runs no query.
        const queries = /(?:cur|cursor|conn|connection|db|database|session|engine|tx|transaction)\w*\.\w+$/i.test(d) || /sql|query|stmt|statement/i.test(params[at(arg)] ?? '');
        if (at(arg) >= 0 && queries) found = { index: at(arg), ruleId: 'PY-SQL-INJECTION', family: 'sql-injection', category: 'SQL Injection', cwe: 'CWE-89', severity: 'High', fix: 'Pass values as query parameters.' };
      } else if (/^(?:requests\.(?:get|post|put|delete|head)|urllib\.request\.urlopen)$/.test(d)) {
        if (arg?._type === 'Call' && /(?:^|\.)Request$/.test(getDottedName((arg as PyCall).func) || '')) arg = (arg as PyCall).args[0];
        arg = arg || getKeywordArg(call, 'url') as PyAstNode;
        if (at(arg) >= 0) found = { index: at(arg), ruleId: 'PY-SSRF', family: 'ssrf', category: 'Server-Side Request Forgery', cwe: 'CWE-918', severity: 'High', fix: 'Allowlist the destination hosts.' };
      }
    });
    // `return jwt.decode(token, options={"verify_signature": False})`
    walkPyAst(fn.node, (n) => {
      if (found || n._type !== 'Return' || !mod) return;
      walkPyAst((n as PyReturn).value, (c) => {
        if (c._type !== 'Call' || this.resolveImportedModuleName(mod, getDottedName((c as PyCall).func) || '') !== 'jwt.decode') return;
        const options = getKeywordArg(c as PyCall, 'options');
        const unsigned = options?._type === 'Dict' && (options as PyDict).keys.some((k, i) => extractConstString(k) === 'verify_signature' && extractConstBool((options as PyDict).values[i]) === false);
        const index = at((c as PyCall).args[0]);
        if (unsigned && index >= 0) found = { index, ruleId: 'PY-JWT-UNVERIFIED', family: 'jwt-unverified', category: 'Broken Authentication', cwe: 'CWE-347', severity: 'Critical', fix: 'Verify the signature with a key and a fixed algorithm list.' };
      });
    });
    this.wrappers.set(fn.id, found);
    return found;
  }

  private entryContext(fn: PyFunctionSymbol, framework: PythonFrameworkKind, isRouteEntry = false): FlowContext {
    return { framework, depth: 0, callStack: new Set([fn.id]), isRouteEntry, urlSourceVars: new Map(), constStrings: new Map() };
  }

  analyzeProject(): void {
    // Hooks and middleware run before any handler and leave values on `g` or the request.
    for (const mod of this.graph.modules.values()) for (const fn of mod.allFunctions) {
      if (this.writesRequestState(fn, mod)) this.analyzeFunctionBody(fn, new Map(), this.entryContext(fn, this.inferModuleFramework(mod)));
    }
    // 1. Analyze every discovered Flask / Django / FastAPI route handler as an entry point
    const analyzedEntryIds = new Set<string>();
    for (const route of [...this.graph.routes, ...classViewRoutes(this.graph)]) {
      const handler = route.handlerFunction;
      if (!handler) continue;
      analyzedEntryIds.add(handler.id);
      const initEnv = this.buildRouteInitialEnv(route);
      this.seedSelf(handler, initEnv, route.framework);
      this.analyzeFunctionBody(handler, initEnv, this.entryContext(handler, route.framework, true));
    }

    // 2. Analyze standalone functions & methods that read request.* / input() / sys.argv, themselves or through a helper
    for (const mod of this.graph.modules.values()) {
      if (!mod.parsed.ok || !mod.parsed.ast) continue;
      const fw = this.inferModuleFramework(mod);
      for (const fn of mod.allFunctions) {
        this.analyzeDecorators(fn, mod, fw);
        if (analyzedEntryIds.has(fn.id)) continue;
        const resolverEnv = this.buildResolverEnv(fn, mod);
        const handed = resolverEnv ? null : this.handlerParamEnv(fn, mod);
        const initEnv = resolverEnv ?? handed ?? new Map<string, PyTaintState>();
        const filled = this.seedSelf(fn, initEnv, fw) && /^(?:get|post|put|patch|delete|head)$/.test(fn.name);
        if (resolverEnv || handed || filled || this.readsInput(fn) || this.readsRequestState(fn)) {
          this.analyzeFunctionBody(fn, initEnv, this.entryContext(fn, fw));
        }
      }

      // 3. Top-level insecure config & direct module-level dangerous patterns (Rule L + top-level sinks)
      this.analyzeModuleConfigAndTopLevel(mod, fw);
    }
  }

  /** Values that hooks and middleware put on `g`, `request.state` or the request, by slot: `g:host`. */
  private readonly requestState = new Map<string, PyTaintState>();

  private requestSlot(node: PyAstNode, mod: PyModuleInfo, given?: ReadonlySet<string>): string | null {
    if (node._type === 'Subscript') {
      const key = extractConstString((node as PySubscript).slice);
      return key && getDottedName((node as PySubscript).value) === 'request' ? `request:${key}` : null;
    }
    const slot = node._type === 'Attribute' ? /^(?:flask\.)?(g|request|request\.(?:state|ctx))\.(\w+)$/.exec(requestName(node, mod, given)) : null;
    if (!slot || (slot[1] === 'g' && !/^flask/.test(mod.imports.get('g')?.rawModule ?? mod.imports.get('flask')?.rawModule ?? ''))) return null;
    return `${slot[1]}:${slot[2]}`;
  }

  private writesRequestState(fn: PyFunctionSymbol, mod: PyModuleInfo): boolean {
    let writes = false;
    if (this.readsInput(fn)) walkPyAst(fn.node, (n) => {
      if (n._type === 'Assign' && (n as PyAssign).targets.some((t) => this.requestSlot(t, mod))) writes = true;
      return !writes;
    });
    return writes;
  }

  /** `prepare`, `dispatch` and the like fill `self` before the verb method runs. */
  private seedSelf(fn: PyFunctionSymbol, env: Env, framework: PythonFrameworkKind): boolean {
    const cls = fn.className && fn.params[0] === 'self' ? this.graph.modules.get(fn.file)?.classes.get(fn.className) : undefined;
    if (!cls) return false;
    const own: Env = new Map();
    for (const name of ['__init__', 'initialize', 'setup', 'initial', 'prepare', 'dispatch']) {
      const before = this.findMethod(cls, name);
      if (before && before.id !== fn.id && this.readsInput(before)) this.analyzeFunctionBody(before, own, this.entryContext(before, framework));
    }
    const self = this.objectState('self', own, cls);
    if (self?.bare) env.set('self', self);
    return !!self?.bare;
  }

  /** `@with_host` calls the function with what it read from the request: the wrapper is followed with the function in its hand. */
  private analyzeDecorators(fn: PyFunctionSymbol, mod: PyModuleInfo, framework: PythonFrameworkKind): void {
    for (const dec of fn.decorators) {
      const maker = resolvePythonCallable(this.graph, mod.file, dec.dottedName).fn;
      if (!maker || maker.id === fn.id || !this.readsInput(maker)) continue;
      const nested = (maker.node.body || []).filter((n) => /FunctionDef$/.test(n._type)) as unknown as PyFunctionSymbol['node'][];
      const holds = dec.callNode ? nested.map((n) => n.args.args?.[0]?.arg) : [maker.params[0]];
      const callables = new Map(holds.filter(Boolean).map((name) => [name, [fn]]));
      if (callables.size) this.analyzeFunctionBody(maker, new Map(), { ...this.entryContext(maker, framework), callables });
    }
  }

  private inferModuleFramework(mod: PyModuleInfo): PythonFrameworkKind {
    for (const imp of mod.imports.values()) {
      const m = imp.rawModule;
      if (m.startsWith('flask')) return 'Flask';
      if (m.startsWith('django') || m.startsWith('rest_framework')) return 'Django';
      if (m.startsWith('fastapi') || m.startsWith('starlette')) return 'FastAPI';
    }
    return 'General Python';
  }

  private inputReaders?: Set<string>;
  /** Reads the request itself or calls something that does. */
  private readsInput(fn: PyFunctionSymbol): boolean {
    if (!this.inputReaders) {
      const readers = (this.inputReaders = new Set<string>());
      const callers = new Map<string, string[]>();
      for (const mod of this.graph.modules.values()) for (const f of mod.allFunctions) {
        if (this.functionDirectlyReadsWebOrCliInput(f, mod)) readers.add(f.id);
        walkPyAst(f.node, (n) => {
          const callee = n._type === 'Call' ? this.calleeOf(n as PyCall, mod, f) : undefined;
          if (callee) callers.set(callee.id, [...(callers.get(callee.id) ?? []), f.id]);
        });
      }
      const open = [...readers];
      for (let id = open.pop(); id; id = open.pop()) for (const caller of callers.get(id) ?? []) if (!readers.has(caller)) {
        readers.add(caller);
        open.push(caller);
      }
    }
    return this.inputReaders.has(fn.id);
  }

  /** The project function a call runs, also an inherited or typed one and `super()`. */
  private calleeOf(call: PyCall, mod: PyModuleInfo, fn: PyFunctionSymbol): PyFunctionSymbol | undefined {
    const dotted = getDottedName(call.func) || '';
    const direct = dotted ? resolvePythonCallable(this.graph, mod.file, dotted, fn.className).fn : undefined;
    if (direct) return direct;
    const own = /^(self|cls|super\(\))\.(\w+)$/.exec(dotted);
    const cls = own && fn.className ? mod.classes.get(fn.className) : undefined;
    if (!cls) return this.resolveTypedMethod(call, mod, fn);
    if (own![1] !== 'super()') return this.findMethod(cls, own![2]);
    return cls.bases.map((b) => this.findMethod(resolvePythonCallable(this.graph, cls.file, b).cls, own![2])).find(Boolean);
  }

  private functionDirectlyReadsWebOrCliInput(fn: PyFunctionSymbol, mod: PyModuleInfo, viaHelper = false): boolean {
    const handler = isRequestHandlerClass(mod, fn.className);
    let found = false;
    walkPyAst(fn.node, (n) => {
      if (found) return false;
      if (n._type === 'Name' && (n as PyName).id === 'environ') {
        found = true;
        return false;
      }
      if (n._type === 'Attribute') {
        const d = requestName(n, mod);
        if (
          (handler && /^self\.(?:path|headers|rfile|requestline|request)\b/.test(d)) ||
          /^self\.get_(?:(?:query_|body_)?arguments?|cookie)$/.test(d) ||
          /^(?:\w+\.)?(?:api|ns)\.payload$/.test(d) ||
          /^request\.(?:session|args|form|values|json|json_body|raw_body|get_json|data|get_data|headers|cookies|files|GET|POST|body|META|COOKIES|FILES|query_params|full_path|path|url|post|multipart|match_info|query|rel_url|forms|params)\b/.test(
            d,
          )
        ) {
          found = true;
          return false;
        }
      } else if (n._type === 'Call') {
        const d = getDottedName((n as PyCall).func) || '';
        const own = d.startsWith('self.') && fn.className ? mod.classes.get(fn.className)?.methods.get(d.slice(5)) : undefined;
        if (d === 'input' || d === 'cgi.FieldStorage' || (own && own !== fn && !viaHelper && this.functionDirectlyReadsWebOrCliInput(own, mod, true))) {
          found = true;
          return false;
        }
      }
    });
    return found;
  }

  /** GraphQL resolver arguments (everything after `info`) come from the client. */
  private buildResolverEnv(fn: PyFunctionSymbol, mod: PyModuleInfo): Map<string, PyTaintState> | null {
    const imports = (re: RegExp) => Array.from(mod.imports.values()).some((i) => re.test(i.rawModule));
    // Tornado passes the groups captured from the URL pattern to the verb method.
    const urlGroups = /^(?:get|post|put|patch|delete|head)$/.test(fn.name) && isRequestHandlerClass(mod, fn.className) && imports(/^tornado/);
    // connexion calls plain functions named in its OpenAPI file, one argument per API parameter.
    const operation = imports(/^connexion/) && !fn.className && fn.params.length > 0 && this.functionDirectlyReadsWebOrCliInput(fn, mod);
    // An MCP tool runs for whoever drives the client, and text the model has read can choose the arguments.
    const tool = isMcpEntry(mod, fn);
    // Django hands the submitted form to `form_valid(self, form)`.
    const formClass = fn.name === 'form_valid' && fn.className ? mod.classes.get(fn.className)?.classAttributes.get('form_class') : undefined;
    const validForm = !!formClass && fn.params.includes('form');
    const at = operation || tool ? -1 : urlGroups ? fn.params.indexOf('self') : fn.params.indexOf('info');
    if (operation || tool || validForm) { /* every parameter counts */ } else if (urlGroups ? fn.params.length < 2 : at < 0 || !imports(GRAPHQL_MODULES)) return null;
    const env = new Map<string, PyTaintState>();
    if (validForm) {
      const objectClass = resolvePythonCallable(this.graph, fn.file, getDottedName(formClass) || '').cls;
      return env.set('form', { ...makeSourceTaint('submitted form `form`', mod.file, fn.line, mod.parsed.lines), objectClass });
    }
    const definite = tool ? servesMcpOverNetwork(this.graph) : !operation;
    for (const param of fn.params.slice(at + 1)) {
      if (tool && (/^(?:self|cls|ctx|context)$/.test(param) || /(?:^|\.)Context\b/.test(fn.paramAnnotations[param] || ''))) continue;
      const taint = makeSourceTaint(`${tool ? 'MCP tool argument' : operation ? 'API parameter' : urlGroups ? 'URL path argument' : 'GraphQL argument'} \`${param}\``, mod.file, fn.line, mod.parsed.lines, { certainty: definite ? 'definite' : 'potential', isStructuredDict: tool && param === 'arguments' });
      if (/^(?:int|float|bool|uuid\.UUID|UUID)$/.test(fn.paramAnnotations[param] || '')) taint.sanitizers.add('int_cast');
      env.set(param, taint);
    }
    return env.size > 0 ? env : null;
  }

  private readonly localTypes = new WeakMap<PyFunctionSymbol, Map<string, string>>();

  /** `name = ClassName(...)` assignments inside a function. */
  private localTypesOf(fn: PyFunctionSymbol): Map<string, string> {
    let types = this.localTypes.get(fn);
    if (types) return types;
    types = new Map();
    walkPyAst(fn.node, (n) => {
      if (n._type !== 'Assign') return;
      const a = n as PyAssign;
      if (a.value._type !== 'Call') return;
      const ctor = getDottedName((a.value as PyCall).func) || '';
      if (/^(?:\w+\.)*[A-Z]\w*$/.test(ctor)) for (const t of a.targets || []) if (t._type === 'Name') types!.set((t as PyName).id, ctor);
    });
    this.localTypes.set(fn, types);
    return types;
  }

  /** `repo.search()` where `repo` is annotated or constructed as a project class, and `Store(db).find()`. */
  private resolveTypedMethod(call: PyCall, mod: PyModuleInfo, fn: PyFunctionSymbol): PyFunctionSymbol | undefined {
    if (call.func._type !== 'Attribute') return undefined;
    const { value, attr } = call.func as { value: PyAstNode; attr: string };
    let typeName: string | undefined;
    if (value._type === 'Name') {
      const id = (value as PyName).id;
      typeName = this.localTypesOf(fn).get(id) || fn.paramAnnotations[id];
      const imported = typeName ? undefined : mod.imports.get(id);
      const home = imported?.resolvedFile ? this.graph.modules.get(imported.resolvedFile) : undefined;
      const instanceOf = home?.instanceTypes.get(imported!.importedName || id);
      if (home && instanceOf) return this.findMethod(resolvePythonCallable(this.graph, home.file, instanceOf).cls, attr);
    } else if (value._type === 'Call') {
      typeName = getDottedName((value as PyCall).func) || undefined;
    }
    return typeName ? this.findMethod(resolvePythonCallable(this.graph, mod.file, typeName).cls, attr) : undefined;
  }

  private findMethod(cls: PyClassSymbol | undefined, name: string, depth = 0): PyFunctionSymbol | undefined {
    if (!cls || depth > 4) return undefined;
    const own = cls.methods.get(name);
    if (own) return own;
    for (const base of cls.bases) {
      const inherited = this.findMethod(resolvePythonCallable(this.graph, cls.file, base).cls, name, depth + 1);
      if (inherited) return inherited;
    }
    return undefined;
  }

  private isNestedIn(inner: PyFunctionSymbol, outer: PyFunctionSymbol): boolean {
    let found = false;
    walkPyAst(outer.node, (n) => {
      if (n === inner.node) found = true;
      return !found;
    });
    return found;
  }

  private mentions(fn: PyFunctionSymbol, state: ReadonlyMap<string, unknown>): boolean {
    let found = false;
    walkPyAst(fn.node, (n) => {
      if (n._type === 'Name' && state.has(`${fn.file}::${(n as PyName).id}`)) found = true;
      return !found;
    });
    return found;
  }

  private readonly lambdas = new Map<string, Map<string, PyLambda>>();

  private everyInterpolationClean(node: PyAstNode | undefined, fn: PyFunctionSymbol, env: Map<string, PyTaintState>): boolean {
    if (node?._type === 'Call' && (node as PyCall).args.length === 1) node = (node as PyCall).args[0];
    if (node?._type === 'Name') {
      const name = (node as PyName).id;
      walkPyAst(fn.node, (n) => {
        if (n._type === 'Assign' && (n as PyAssign).targets.some((t) => getDottedName(t) === name)) node = (n as PyAssign).value;
        return;
      });
    }
    let clean = true;
    walkPyAst(node, (n) => {
      if (n._type !== 'FormattedValue') return;
      const name = getDottedName((n as PyFormattedValue).value);
      const tags = name ? env.get(name)?.sanitizers : undefined;
      // `response["status"]` is not numeric just because the id sent to fetch `response` was.
      let readOut = false;
      walkPyAst(fn.node, (a) => {
        if (a._type === 'Assign' && (a as PyAssign).targets.some((t) => getDottedName(t) === name)) readOut = (a as PyAssign).value._type === 'Subscript';
        return;
      });
      if (name && !tags?.has('strict_allowlist') && (readOut || !tags?.has('int_cast'))) clean = false;
    });
    return clean;
  }

  private lambdaFor(fn: PyFunctionSymbol, mod: PyModuleInfo, name: string): PyLambda | undefined {
    let local = this.lambdas.get(fn.id);
    if (!local) {
      const found = new Map<string, PyLambda>();
      walkPyAst(fn.node, (n) => {
        if (n._type === 'Assign' && (n as PyAssign).value._type === 'Lambda') {
          for (const t of (n as PyAssign).targets) found.set(getDottedName(t) || '', (n as PyAssign).value as PyLambda);
        }
        return;
      });
      this.lambdas.set(fn.id, (local = found));
    }
    const shared = mod.topLevelAssigns.get(name)?.value;
    if (local.has(name) || shared) return local.get(name) ?? (shared?._type === 'Lambda' ? (shared as PyLambda) : undefined);
    // Also a global set inside `if __name__ == "__main__":`.
    let global = this.lambdas.get(mod.file);
    if (!global) {
      this.lambdas.set(mod.file, (global = new Map()));
      if (/=\s*lambda\b/.test(mod.parsed.content)) walkPyAst(mod.parsed.ast, (n) => {
        if (/^(?:Async)?FunctionDef$|^ClassDef$/.test(n._type)) return false;
        if (n._type === 'Assign' && (n as PyAssign).value._type === 'Lambda') for (const target of (n as PyAssign).targets) global!.set(getDottedName(target) || '', (n as PyAssign).value as PyLambda);
        return;
      });
    }
    return global.get(name);
  }

  /** What `value.name` or `value["name"]` holds. */
  private fieldOf(t: PyTaintState, name: string, byKey = false): State {
    if (t.cleanFields?.has(name)) return null;
    const known = t.fields?.get(name);
    if (!known && (t.bare || t.fields?.has(name) || (byKey && t.fields))) return null;
    const value = cloneTaint(known ?? t);
    if (!known) value.fields = value.positions = undefined;
    const declared = t.objectClass && declaredField(this.graph, t.objectClass, name);
    if (!declared) return value;
    if (!known?.objectClass) value.objectClass = declared.cls;
    return declared.tag ? withSanitizer(value, declared.tag) : value;
  }

  /** The object a name stands for, with the attributes that were set one by one: `job.host = ...`. */
  private objectState(name: string, env: Env, cls?: PyClassSymbol): State {
    const own = env.get(name) ?? null;
    if (own && !own.bare) return own;
    const fields = new Map<string, State>(own?.fields);
    const cleanFields = new Set(own?.cleanFields);
    for (const key of env.keys()) {
      const attr = key.startsWith(`${name}.`) ? key.slice(name.length + 1).split(/[.[]/)[0] : '';
      if (!attr) continue;
      const value = env.get(`${name}.${attr}`) ?? this.objectState(`${name}.${attr}`, env);
      if (value) fields.set(attr, value);
      cleanFields.delete(attr);
    }
    const state = keyed(fields);
    return state && { ...state, bare: true, objectClass: own?.objectClass ?? cls, cleanFields };
  }

  /** Puts an object back under its name after a method changed it. */
  private storeObject(name: string, env: Env, state: State): void {
    for (const key of [...env.keys()]) if (key.startsWith(`${name}.`)) env.delete(key);
    if (state) env.set(name, state);
    else env.delete(name);
  }

  private classOfLocal(name: string, mod: PyModuleInfo, fn: PyFunctionSymbol): PyClassSymbol | undefined {
    if (name === 'self') return fn.className ? mod.classes.get(fn.className) : undefined;
    const type = this.localTypesOf(fn).get(name) || mod.instanceTypes.get(name);
    return type ? resolvePythonCallable(this.graph, mod.file, type).cls : undefined;
  }

  /** `if job.kind not in KINDS` looks at a part of a larger value: give the part an entry of its own to mark. */
  private splitOut(effects: GuardEffect[], env: Env): void {
    for (const { varName } of effects) {
      const parts = env.has(varName) ? [] : varName.split(/[.[]/);
      const base = parts.length === 2 ? env.get(parts[0]) : undefined;
      const part = base && this.fieldOf(base, parts[1].replace(/\]$/, ''), varName.endsWith(']'));
      if (part) env.set(varName, part);
    }
  }

  /** A literal set, list, tuple or dict of constants, directly or through a local, module or imported name. */
  private isConstantCollection(node: PyAstNode, mod: PyModuleInfo, env: Map<string, PyTaintState>, depth = 0, fn?: PyFunctionSymbol): boolean {
    if (depth > 4) return false;
    if (node._type === 'Set' || node._type === 'List' || node._type === 'Tuple') {
      return (node as PyListOrTuple).elts.every((e) => e._type === 'Constant');
    }
    if (node._type === 'Dict') return (node as PyDict).keys.every((k) => k?._type === 'Constant');
    if (node._type === 'Call') {
      const call = node as PyCall;
      return /^(?:set|frozenset|tuple|list)$/.test(getDottedName(call.func) || '') && !!call.args[0] && this.isConstantCollection(call.args[0], mod, env, depth + 1);
    }
    const name = getDottedName(node);
    if (!name || env.has(name)) return false;
    const [head, attr] = name.split('.');
    if (fn && !attr) {
      const assigned: PyAstNode[] = [];
      walkPyAst(fn.node, (n) => {
        if (n._type === 'Assign' && (n as PyAssign).targets.some((target) => getDottedName(target) === head)) assigned.push((n as PyAssign).value);
      });
      if (assigned.length > 0) return assigned.every((value) => this.isConstantCollection(value, mod, new Map(), depth + 1));
    }
    const own = attr ? undefined : mod.topLevelAssigns.get(head);
    if (own) return this.isConstantCollection(own.value, mod, new Map(), depth + 1);
    const imp = mod.imports.get(head);
    const home = imp?.resolvedFile ? this.graph.modules.get(imp.resolvedFile) : undefined;
    const symbol = attr ?? (imp?.resolvedSymbol || imp?.importedName);
    const assign = home && symbol ? home.topLevelAssigns.get(symbol) : undefined;
    return !!assign && this.isConstantCollection(assign.value, home!, new Map(), depth + 1);
  }

  /** `any(_inside(path, root) for root in roots)`: what a yes/no function of the project, or `any`, checks when it says yes. */
  private helperEffects(test: PyAstNode, mod: PyModuleInfo, fn: PyFunctionSymbol, depth = 0): GuardEffect[] {
    if (depth > 4) return [];
    const inner = (n: PyAstNode) => this.helperEffects(n, mod, fn, depth + 1);
    if (test._type === 'UnaryOp' && (test as PyUnaryOp).op === 'Not') return inner((test as PyUnaryOp).operand).map((e) => ({ ...e, positiveBranchSafe: !e.positiveBranchSafe }));
    if (test._type === 'BoolOp') {
      const and = (test as PyBoolOp).op === 'And';
      return (test as PyBoolOp).values.flatMap(inner).filter((e) => e.positiveBranchSafe === and);
    }
    if (test._type !== 'Call') return [];
    const call = test as PyCall;
    if (getDottedName(call.func) === 'any') {
      const each = call.args[0] as unknown as { _type: string; elt: PyAstNode; generators: { target: PyAstNode }[] } | undefined;
      if (each?._type !== 'GeneratorExp' && each?._type !== 'ListComp') return [];
      const own = new Set(each.generators.map((g) => getDottedName(g.target)));
      return [...inspectGuardCondition(each.elt), ...inner(each.elt)].filter((e) => e.positiveBranchSafe && !own.has(e.varName));
    }
    const callee = this.calleeOf(call, mod, fn);
    if (!callee) return [];
    const answers: (PyAstNode | null | undefined)[] = [];
    walkPyAst(callee.node, (n) => { if (n._type === 'Return') answers.push((n as PyReturn).value); });
    const yes = answers.filter((a) => a && extractConstBool(a) !== false) as PyAstNode[];
    // Every way to say yes has to be the check itself.
    if (yes.length !== 1) return [];
    const home = this.graph.modules.get(callee.file) ?? mod;
    const method = !!callee.className && /^(?:self|cls)$/.test(callee.params[0] ?? '');
    return [...inspectGuardCondition(yes[0]), ...this.helperEffects(yes[0], home, callee, depth + 1)].filter((e) => e.positiveBranchSafe).flatMap((e) => {
      const at = callee.params.indexOf(e.varName) - (method ? 1 : 0);
      const varName = at >= 0 ? getDottedName(call.args[at]) : null;
      return varName ? [{ ...e, varName }] : [];
    });
  }

  /** `CHOICES.get(key)` / `CHOICES[key]` on a module dict of constants yields a constant. */
  private isConstantTable(node: PyAstNode, mod: PyModuleInfo, env: Map<string, PyTaintState>): boolean {
    let table: PyAstNode | undefined = node;
    if (node._type === 'Name') {
      const id = (node as PyName).id;
      table = env.has(id) ? undefined : mod.topLevelAssigns.get(id)?.value;
    }
    // An empty literal is filled at run time, so it is not a table of constants.
    const values = table?._type === 'Dict' ? (table as PyDict).values : [];
    return values.length > 0 && values.every((v) => v._type === 'Constant');
  }

  private buildRouteInitialEnv(route: PyRouteRecord): Map<string, PyTaintState> {
    const env = new Map<string, PyTaintState>();
    const fn = route.handlerFunction!;
    const mod = this.graph.modules.get(fn.file);
    const lines = mod?.parsed.lines || [];

    const pathParamSet = new Set(route.pathParams);

    for (const param of fn.params) {
      if (param === 'self' || param === 'cls' || param === 'request' || param === 'req') continue;
      const declared = parameterType(this.graph, fn, param);
      const dependency = route.framework === 'FastAPI' ? dependencyOf(this.graph, fn, param) : null;
      const ownInit = this.findMethod(dependency?.cls, '__init__');
      if (dependency && (ownInit || !dependency.cls)) {
        const value = dependency.credential
          ? makeSourceTaint(`FastAPI credential \`${param}\` (${route.methods[0]} ${route.path})`, fn.file, fn.line, lines)
          : this.runDependency(dependency.fn ?? ownInit, dependency.cls, route);
        if (value) env.set(param, value);
        continue;
      }
      const ann = (fn.paramAnnotations[param] || '').toLowerCase();
      const defNode = fn.paramDefaults[param];
      const defDotted = defNode && defNode._type === 'Call' ? getDottedName((defNode as PyCall).func) || '' : '';
      const defShort = defDotted.split('.').pop() || '';

      const annName = fn.paramAnnotations[param] || '';
      const model = dependency?.cls ?? declared.cls ?? (/^[A-Z]/.test(annName) ? resolvePythonCallable(this.graph, fn.file, annName).cls : undefined);
      // `x: Model = Depends()` builds the model from the query string.
      const classDependency = !!dependency?.cls;

      // Skip FastAPI Depends()/Security()/Response/BackgroundTasks/Session params. Match the framework's
      // types only: a request body model called `DeserializeRequest` is attacker data.
      if (
        (defShort === 'Depends' && !classDependency) ||
        defShort === 'Security' ||
        /(?:^|\.)(?:(?:async)?session|request|backgroundtasks|httpconnection|websocket|(?:json|html|plaintext|redirect|streaming|file)?response)$/.test(ann)
      ) {
        continue;
      }

      // Check if param is an integer/bool/UUID typed path/query parameter (safe for SQLi/CMDI/path)
      const isSafeScalarType = ann === 'int' || ann === 'float' || ann === 'bool' || ann === 'uuid' || ann.endsWith('.uuid') || declared.tag === 'int_cast';

      if (route.framework === 'FastAPI') {
        const isUpload = ann.includes('uploadfile') || defShort === 'File';
        const isDictLike =
          ann === 'dict' ||
          ann.startsWith('dict') ||
          ann === 'any' ||
          defShort === 'Body' ||
          // Only the outer name of `Optional[str]` is kept: a typing wrapper says nothing about a dict.
          (/^[A-Z]/.test(annName) && !/^(?:typing\.)?(?:Optional|Union|Annotated|List)$/.test(annName) && !isSafeScalarType && !isUpload);

        const taint = makeSourceTaint(
          `FastAPI parameter \`${param}\` (${route.methods[0]} ${route.path})`,
          fn.file,
          fn.line,
          lines,
          { isStructuredDict: isDictLike },
        );
        if (isSafeScalarType) taint.sanitizers.add('int_cast');
        if (declared.tag) taint.sanitizers.add(declared.tag);
        if (model?.bases.some((b) => /Enum$/.test(b))) taint.sanitizers.add('strict_allowlist');
        taint.objectClass = model;
        if (isUpload) {
          env.set(`${param}.filename`, makeSourceTaint(`FastAPI UploadFile \`${param}.filename\``, fn.file, fn.line, lines, { isUploadFilename: true }));
        }
        env.set(param, taint);
      } else if (pathParamSet.has(param) || route.allParamsAreInput) {
        const taint = this.pathParameter(route, param, lines);
        if (isSafeScalarType) taint.sanitizers.add('int_cast');
        env.set(param, taint);
      }
    }
    // `def get(self, request, **kwargs)`, and Django's `self.kwargs`.
    const inUrl = route.framework === 'FastAPI' ? null : keyed(new Map(route.pathParams.map((p) => [p, this.pathParameter(route, p, lines)])));
    const rest = fn.node.args.kwarg?.arg;
    if (inUrl && rest) env.set(rest, inUrl);
    if (inUrl && fn.className) env.set('self.kwargs', inUrl);
    return env;
  }

  private pathParameter(route: PyRouteRecord, param: string, lines: string[]): PyTaintState {
    const fn = route.handlerFunction!;
    const taint = makeSourceTaint(`${route.framework} route parameter \`${param}\` (${route.path})`, fn.file, fn.line, lines);
    const tag = pathParameterTag(route, param);
    if (tag) taint.sanitizers.add(tag);
    if (new RegExp(`(?:<|\\{)(?:string:)?${param}(?:>|\\})`).test(route.path)) taint.sanitizers.add('path_segment');
    return taint;
  }

  private readonly openDependencies = new Set<string>();

  /** FastAPI fills the parameters of a dependency from the request, as it does for the route, and hands over what it returns. */
  private runDependency(target: PyFunctionSymbol | undefined, cls: PyClassSymbol | undefined, route: PyRouteRecord): State {
    if (!target || this.openDependencies.has(target.id)) return null;
    this.openDependencies.add(target.id);
    const env = this.buildRouteInitialEnv({ ...route, handlerFunction: target });
    const given = cls ? [...env.values()].reduce<State>((acc, t) => mergeTaint(acc, valueOf(t)), null) : null;
    const returned = this.analyzeFunctionBody(target, env, this.entryContext(target, route.framework));
    this.openDependencies.delete(target.id);
    return cls ? this.builtObject(given, cls, target, env, env) : returned;
  }

  private resolveConstString(
    node: PyAstNode | null | undefined,
    mod: PyModuleInfo,
    constStrings: Map<string, string>,
    depth = 0,
  ): string | null {
    if (!node || depth > 4) return null;
    const direct = extractConstString(node);
    if (direct !== null) return direct;

    if (node._type === 'Name') {
      const id = (node as PyName).id;
      if (constStrings.has(id)) return constStrings.get(id)!;
      const top = mod.topLevelAssigns.get(id);
      if (top) {
        const topLit = this.resolveConstString(top.value, mod, new Map(), depth + 1);
        if (topLit !== null) return topLit;
      }
      const imp = mod.imports.get(id);
      if (imp?.resolvedFile) {
        const targetMod = this.graph.modules.get(imp.resolvedFile);
        const symName = imp.resolvedSymbol || imp.importedName;
        if (targetMod && symName) {
          const impTop = targetMod.topLevelAssigns.get(symName);
          if (impTop) {
            return this.resolveConstString(impTop.value, targetMod, new Map(), depth + 1);
          }
        }
      }
      return null;
    }

    if (node._type === 'Attribute') {
      const dotted = getDottedName(node);
      if (dotted && dotted.includes('.')) {
        const parts = dotted.split('.');
        const modAlias = parts[0];
        const attrName = parts.slice(1).join('.');
        const imp = mod.imports.get(modAlias);
        if (imp?.resolvedFile) {
          const targetMod = this.graph.modules.get(imp.resolvedFile);
          const impTop = targetMod?.topLevelAssigns.get(attrName);
          if (targetMod && impTop) {
            return this.resolveConstString(impTop.value, targetMod, new Map(), depth + 1);
          }
        }
      }
      return null;
    }

    if (node._type === 'BinOp') {
      const bo = node as PyBinOp;
      if (bo.op === 'Add') {
        const left = this.resolveConstString(bo.left, mod, constStrings, depth + 1);
        const right = this.resolveConstString(bo.right, mod, constStrings, depth + 1);
        if (left !== null && right !== null) return left + right;
      }
    }

    return null;
  }

  private analyzeFunctionBody(
    fn: PyFunctionSymbol,
    env: Map<string, PyTaintState>,
    ctx: FlowContext,
  ): PyTaintState | null {
    this.analyzedFunctions.add(fn.id);
    const mod = this.graph.modules.get(fn.file);
    if (!mod) return null;

    // Seed local constant string table with module-level string constants (excluding tainted params)
    const seededConsts = new Map<string, string>(ctx.constStrings);
    for (const [k, assign] of mod.topLevelAssigns.entries()) {
      if (env.has(k) || seededConsts.has(k)) continue;
      const lit = extractConstString(assign.value);
      if (lit !== null) seededConsts.set(k, lit);
    }
    const out = { value: null as State };
    const localCtx: FlowContext = { ...ctx, constStrings: seededConsts, callables: new Map(ctx.callables), out };
    this.analyzeStatements(fn.node.body || [], mod, fn, env, localCtx, out);
    return out.value;
  }

  private analyzeStatements(
    stmts: PyAstNode[],
    mod: PyModuleInfo,
    fn: PyFunctionSymbol,
    env: Map<string, PyTaintState>,
    ctx: FlowContext,
    retCollector: { value: PyTaintState | null },
  ): void {
    for (const stmt of stmts) {
      this.nodeVisits++;
      if (this.nodeVisits > MAX_NODE_VISITS) {
        this.flowsSkippedDueToBudgets++;
        this.budgetExhaustionReasons.add(
          `Python taint AST visit budget reached (${MAX_NODE_VISITS} nodes); remaining paths skipped conservatively.`,
        );
        return;
      }

      switch (stmt._type) {
        case 'Assign': {
          const a = stmt as PyAssign;
          const held = this.evalRaw(a.value, mod, fn, env, ctx);
          const valTaint = valueOf(held);
          const functions = this.callablesOf(a.value, mod, fn, ctx);
          const constStr = valTaint ? null : this.resolveConstString(a.value, mod, ctx.constStrings);
          this.trackUrlParseAlias(a.targets, a.value, ctx);
          if (valTaint) for (const target of a.targets || []) {
            const base = target._type === 'Subscript' ? (target as PySubscript).value : target;
            const name = base._type === 'Name' ? (base as PyName).id : '';
            const shared = name && mod.topLevelAssigns.has(name) && (target._type === 'Subscript' || fn.node.body.some((s) => s._type === 'Global'));
            if (shared) this.moduleState.set(`${mod.file}::${name}`, valTaint);
          }
          if (valTaint) this.checkLocationHeader(a, valTaint, mod, fn, ctx.framework);
          for (const target of a.targets || []) {
            this.assignTarget(target, held, mod, env, a.lineno || fn.line);
            const slot = valTaint && this.requestSlot(target, mod, ctx.requestNames);
            if (slot) this.requestState.set(slot, mergeTaint(this.requestState.get(slot) ?? null, valTaint)!);
            if (target._type === 'Name') {
              if (functions.length) ctx.callables?.set((target as PyName).id, functions);
              else ctx.callables?.delete((target as PyName).id);
            }
            // `name, ext = os.path.splitext(x)`: an extension has no separator.
            if (valTaint && a.value._type === 'Call' && /(?:^|\.)splitext$/.test(getDottedName((a.value as PyCall).func) || '') && target._type === 'Tuple') {
              const ext = getDottedName((target as PyListOrTuple).elts[1]);
              if (ext && env.has(ext)) env.set(ext, withSanitizer(env.get(ext)!, 'path_basename'));
            }
            const names = extractTargetIdentifiers(target);
            for (const name of names) {
              if (constStr !== null) ctx.constStrings.set(name, constStr);
              else ctx.constStrings.delete(name);
            }
          }
          break;
        }
        case 'AnnAssign': {
          const aa = stmt as PyAnnAssign;
          if (aa.value) {
            const valTaint = this.evalRaw(aa.value, mod, fn, env, ctx);
            const constStr = valTaint ? null : this.resolveConstString(aa.value, mod, ctx.constStrings);
            this.trackUrlParseAlias([aa.target], aa.value, ctx);
            this.assignTarget(aa.target, valTaint, mod, env, aa.lineno || fn.line);
            for (const name of extractTargetIdentifiers(aa.target)) {
              if (constStr !== null) ctx.constStrings.set(name, constStr);
              else ctx.constStrings.delete(name);
            }
          }
          break;
        }
        case 'AugAssign': {
          const aug = stmt as PyAugAssign;
          const targetName = getDottedName(aug.target);
          const existing = targetName ? env.get(targetName) || null : null;
          const prevConst = targetName ? ctx.constStrings.get(targetName) || null : null;
          const rhs = this.evalExpr(aug.value, mod, fn, env, ctx);
          const rhsConst = rhs ? null : this.resolveConstString(aug.value, mod, ctx.constStrings);
          let combined = mergeTaint(existing, rhs);
          if (combined) {
            const sqlHit =
              (prevConst !== null && isSqlStringLiteral(prevConst)) ||
              (rhsConst !== null && isSqlStringLiteral(rhsConst));
            if (sqlHit && !combined.hasSqlKeyword) {
              combined = cloneTaint(combined);
              combined.hasSqlKeyword = true;
            }
            if (!combined.hasHtml && (looksLikeHtmlTemplate(prevConst || '') || looksLikeHtmlTemplate(rhsConst || ''))) {
              combined = cloneTaint(combined);
              combined.hasHtml = true;
            }
          }
          this.assignTarget(aug.target, combined, mod, env, aug.lineno || fn.line);
          if (targetName) {
            if (!combined && prevConst !== null && rhsConst !== null) {
              ctx.constStrings.set(targetName, prevConst + rhsConst);
            } else {
              ctx.constStrings.delete(targetName);
            }
          }
          break;
        }
        case 'Expr': {
          this.evalExpr((stmt as PyExprStmt).value, mod, fn, env, ctx);
          break;
        }
        case 'Raise': {
          // aiohttp redirects are raised: `raise web.HTTPFound(target)`
          const { exc } = stmt as unknown as { exc?: PyAstNode };
          let carried = this.evalExpr(exc, mod, fn, env, ctx);
          if (exc?._type === 'Call' && ctx.raised) for (const arg of (exc as PyCall).args) carried = mergeTaint(carried, this.evalExpr(arg, mod, fn, env, ctx));
          if (carried && ctx.raised) ctx.raised.value = mergeTaint(ctx.raised.value, flat(carried));
          break;
        }
        case 'Return': {
          const ret = stmt as PyReturn;
          if (ret.value) {
            const held = this.evalRaw(ret.value, mod, fn, env, ctx);
            const valTaint = valueOf(held);
            if (held) retCollector.value = mergeTaint(retCollector.value, held);
            if (valTaint) {
              // Check direct HTML XSS return from Flask/FastAPI/Django route handler
              if (ctx.isRouteEntry) {
                this.checkDirectHtmlReturnSink(ret, valTaint, mod, fn, ctx.framework);
              }
            }
          }
          break;
        }
        case 'If': {
          const ifNode = stmt as PyIf;
          this.evalExpr(ifNode.test, mod, fn, env, ctx);
          const guardEffects = inspectGuardCondition(ifNode.test, (node) => this.isConstantCollection(node, mod, env, 0, fn));
          // Expand guard effects to original URL vars aliased via urlparse(url)
          guardEffects.push(...this.helperEffects(ifNode.test, mod, fn));
          const expandedEffects: GuardEffect[] = [...guardEffects];
          for (const eff of guardEffects) {
            const origUrl = ctx.urlSourceVars.get(eff.varName);
            if (origUrl) {
              expandedEffects.push({ ...eff, varName: origUrl });
            }
          }

          const thenEnv = cloneEnv(env);
          const thenCtx = { ...ctx, constStrings: new Map(ctx.constStrings) };
          this.splitOut(expandedEffects, thenEnv);
          applyGuardEffects(thenEnv, expandedEffects, true);
          this.analyzeStatements(ifNode.body || [], mod, fn, thenEnv, thenCtx, retCollector);

          const elseEnv = cloneEnv(env);
          const elseCtx = { ...ctx, constStrings: new Map(ctx.constStrings) };
          this.splitOut(expandedEffects, elseEnv);
          applyGuardEffects(elseEnv, expandedEffects, false);
          if (ifNode.orelse && ifNode.orelse.length > 0) {
            this.analyzeStatements(ifNode.orelse, mod, fn, elseEnv, elseCtx, retCollector);
          }

          const thenTerminates = isBranchTerminating(ifNode.body || []);
          if (thenTerminates) this.markAuthenticated(ifNode.test, fn, elseEnv);
          const elseTerminates = isBranchTerminating(ifNode.orelse || []);

          let merged: Map<string, PyTaintState>;
          if (thenTerminates && !elseTerminates) {
            // Post-guard path continues from elseEnv (carries early-return sanitizer narrowing!)
            merged = elseEnv;
            ctx.constStrings = elseCtx.constStrings;
          } else if (!thenTerminates && elseTerminates) {
            merged = thenEnv;
            ctx.constStrings = thenCtx.constStrings;
          } else {
            merged = mergeEnvs(env, thenEnv, elseEnv);
            // Keep only constants that agree across branches (or drop tainted ones)
            const mergedConsts = new Map<string, string>();
            for (const [k, v] of thenCtx.constStrings.entries()) {
              if (!merged.has(k) && elseCtx.constStrings.get(k) === v) {
                mergedConsts.set(k, v);
              }
            }
            ctx.constStrings = mergedConsts;
          }

          env.clear();
          for (const [k, v] of merged.entries()) env.set(k, v);
          break;
        }
        case 'Match': {
          const m = stmt as PyMatch;
          const subject = this.evalExpr(m.subject, mod, fn, env, ctx);
          const branchEnvs: Map<string, PyTaintState>[] = [];
          for (const c of m.cases || []) {
            const caseEnv = cloneEnv(env);
            // `case other:` and `case [first, *rest]:` bind parts of the subject.
            if (subject) walkPyAst(c.pattern, (p) => {
              const captured = p as unknown as { name?: unknown; rest?: unknown };
              for (const id of [captured.name, captured.rest]) if (typeof id === 'string') caseEnv.set(id, cloneTaint(subject));
              return;
            });
            if (c.guard) this.evalExpr(c.guard, mod, fn, caseEnv, ctx);
            this.analyzeStatements(c.body || [], mod, fn, caseEnv, ctx, retCollector);
            branchEnvs.push(caseEnv);
          }
          if (branchEnvs.length > 0) {
            let acc = branchEnvs[0];
            for (let i = 1; i < branchEnvs.length; i++) {
              acc = mergeEnvs(env, acc, branchEnvs[i]);
            }
            env.clear();
            for (const [k, v] of acc.entries()) env.set(k, v);
          }
          break;
        }
        case 'For':
        case 'AsyncFor': {
          const fNode = stmt as PyFor;
          const iterTaint = this.evalExpr(fNode.iter, mod, fn, env, ctx);
          this.assignTarget(fNode.target, iterTaint && { ...iterTaint, positions: undefined }, mod, env, fNode.lineno || fn.line);
          this.rememberEntries(fNode, env);
          this.analyzeStatements(fNode.body || [], mod, fn, env, ctx, retCollector);
          if (fNode.orelse?.length) {
            this.analyzeStatements(fNode.orelse, mod, fn, env, ctx, retCollector);
          }
          break;
        }
        case 'While': {
          const w = stmt as PyWhile;
          this.evalExpr(w.test, mod, fn, env, ctx);
          this.analyzeStatements(w.body || [], mod, fn, env, ctx, retCollector);
          break;
        }
        case 'With':
        case 'AsyncWith': {
          const w = stmt as PyWith;
          for (const item of w.items || []) {
            let ctxTaint = this.evalRaw(item.context_expr, mod, fn, env, ctx);
            // `with Job(host) as h`: the name gets what `__enter__` returns.
            const enter = ['__enter__', '__aenter__'].find((m) => this.findMethod(ctxTaint?.objectClass, m));
            if (enter) ctxTaint = this.evalRaw(methodCall(item.context_expr, enter), mod, fn, env, ctx);
            if (item.optional_vars && ctxTaint) {
              this.assignTarget(item.optional_vars, ctxTaint, mod, env, w.lineno || fn.line);
            }
          }
          this.analyzeStatements(w.body || [], mod, fn, env, ctx, retCollector);
          break;
        }
        case 'Try':
        case 'TryStar': {
          const t = stmt as PyTry;
          const tryEnv = cloneEnv(env);
          const raised = { value: null as State };
          this.analyzeStatements(t.body || [], mod, fn, tryEnv, { ...ctx, raised }, retCollector);
          const tryBody = cloneEnv(tryEnv);
          if (t.orelse?.length) {
            this.analyzeStatements(t.orelse, mod, fn, tryEnv, ctx, retCollector);
          }
          let merged = tryEnv;
          for (const h of t.handlers || []) {
            // The body may have stopped anywhere, so what it had assigned by then is there too.
            const hEnv = mergeEnvs(env, env, tryBody);
            const name = (h as unknown as { name?: string }).name;
            if (name) {
              if (raised.value) hEnv.set(name, { ...raised.value, certainty: 'potential' });
              else hEnv.delete(name);
            }
            this.analyzeStatements(h.body || [], mod, fn, hEnv, ctx, retCollector);
            if (!isBranchTerminating(h.body || [])) merged = mergeEnvs(env, merged, hEnv);
          }
          env.clear();
          for (const [k, v] of merged.entries()) env.set(k, v);
          if (t.finalbody?.length) {
            this.analyzeStatements(t.finalbody, mod, fn, env, ctx, retCollector);
          }
          break;
        }
        case 'FunctionDef':
        case 'AsyncFunctionDef': {
          // Nested closure function: analyze with snapshot of enclosing env if called later OR right here
          const nestedName = (stmt as { name: string }).name;
          const nestedSym = mod.allFunctions.find(
            (f) => f.name === nestedName && f.line === (stmt.lineno || 0),
          );
          if (nestedSym && !ctx.callStack.has(nestedSym.id)) {
            const closureEnv = cloneEnv(env);
            const nextStack = new Set(ctx.callStack);
            nextStack.add(nestedSym.id);
            this.analyzeFunctionBody(nestedSym, closureEnv, {
              ...ctx,
              depth: ctx.depth + 1,
              callStack: nextStack,
              isRouteEntry: false,
            });
          }
          break;
        }
        default:
          break;
      }
    }
  }

  /** After `if not hmac.compare_digest(...): return`, the message that was MAC'd is trustworthy. */
  private markAuthenticated(test: PyAstNode, fn: PyFunctionSymbol, env: Map<string, PyTaintState>): void {
    const not = test._type === 'UnaryOp' && (test as PyUnaryOp).op === 'Not' ? (test as PyUnaryOp).operand : null;
    if (not?._type !== 'Call' || !/compare_digest$/.test(getDottedName((not as PyCall).func) || '')) return;
    walkPyAst(fn.node, (n) => {
      if (n._type !== 'Call' || getDottedName((n as PyCall).func) !== 'hmac.new') return;
      let message = (n as PyCall).args[1];
      const inner = message?._type === 'Call' ? (message as PyCall).func : undefined;
      if (inner?._type === 'Attribute' && (inner as unknown as { attr: string }).attr === 'encode') message = (inner as unknown as { value: PyAstNode }).value;
      const name = message ? getDottedName(message) : null;
      const taint = name ? env.get(name) : undefined;
      if (name && taint) env.set(name, withSanitizer(taint, 'authenticated'));
    });
  }

  /** The text of a local that is assigned once, from a literal. */
  private localConst(node: PyAstNode, fn: PyFunctionSymbol): string {
    if (node._type !== 'Name') return '';
    const values: (string | null | undefined)[] = [];
    walkPyAst(fn.node, (n) => {
      if (n._type === 'Assign' && (n as PyAssign).targets.some((t) => t._type === 'Name' && (t as PyName).id === (node as PyName).id)) values.push(extractConstString((n as PyAssign).value));
    });
    return values.length === 1 ? values[0] || '' : '';
  }

  /** Computes a MAC and compares it: the decoded parts belong to the function that checks the signature. */
  private checksMac(fn: PyFunctionSymbol): boolean {
    const macs = new Set<string>();
    let checked = false;
    const holdsMac = (node: PyAstNode): boolean => {
      let found = false;
      walkPyAst(node, (n) => {
        if (/^hmac\.(?:new|digest)$/.test(getDottedName((n as PyCall).func) || '') || (n._type === 'Name' && macs.has((n as PyName).id))) found = true;
        return !found;
      });
      return found;
    };
    walkPyAst(fn.node, (n) => {
      if (n._type === 'Assign' && holdsMac((n as PyAssign).value)) for (const t of (n as PyAssign).targets) for (const name of extractTargetIdentifiers(t)) macs.add(name);
      if (n._type === 'Compare' && holdsMac(n)) checked = true;
      if (n._type === 'Call' && /compare_digest$/.test(getDottedName((n as PyCall).func) || '') && holdsMac(n)) checked = true;
    });
    return checked;
  }

  private trackUrlParseAlias(
    targets: PyAstNode[],
    value: PyAstNode,
    ctx: { urlSourceVars: Map<string, string> },
  ): void {
    const attr = value._type === 'Attribute' ? (value as { attr: string; value: PyAstNode }) : null;
    if (attr && /^(?:hostname|netloc)$/.test(attr.attr)) value = attr.value;
    if (value._type !== 'Call') return;
    const call = value as PyCall;
    const dotted = getDottedName(call.func) || '';
    const short = dotted.split('.').pop() || '';
    if (short === 'urlparse' || short === 'urlsplit') {
      const srcVar = getDottedName(call.args[0]);
      if (!srcVar) return;
      for (const t of targets) {
        const tName = getDottedName(t);
        if (tName) ctx.urlSourceVars.set(tName, srcVar);
      }
    }
  }

  private assignTarget(
    target: PyAstNode,
    valTaint: PyTaintState | null,
    mod: PyModuleInfo,
    env: Map<string, PyTaintState>,
    line: number,
  ): void {
    const targets = target._type === 'Tuple' ? (target as PyListOrTuple).elts : [];
    if (valTaint?.positions && valTaint.positions.length === targets.length && !targets.some((t) => t._type === 'Starred')) {
      targets.forEach((t, i) => this.assignTarget(t, valTaint.positions![i], mod, env, line));
      return;
    }
    if (target._type === 'Subscript' && this.assignKey(target as PySubscript, valTaint, mod, env, line)) return;
    if (target._type === 'Name') {
      // A new value leaves nothing of what was set on the old one.
      const { id } = target as PyName;
      for (const key of [...env.keys()]) if (key.startsWith(`${id}.`) || key.startsWith(`${id}[`)) env.delete(key);
    }
    if (target._type === 'Attribute' && !valTaint) {
      const { value, attr } = target as unknown as { value: PyAstNode; attr: string };
      const owner = getDottedName(value) || '';
      const state = env.get(owner);
      if (state) env.set(owner, { ...cloneTaint(state), cleanFields: new Set([...(state.cleanFields ?? []), attr]) });
    }
    const names = extractTargetIdentifiers(target);
    for (const name of names) {
      if (valTaint) {
        const next = cloneTaint(valTaint, {
          role: 'propagator',
          label: `Assigned to \`${name}\``,
          file: mod.file,
          line,
          snippet: getPySnippet(mod.parsed.lines, line),
        });
        env.set(name, next);
      } else {
        // Reassigned to a safe/constant value -> kill prior taint!
        env.delete(name);
      }
    }
  }

  /** `d["host"] = x` changes one key and leaves the others as they are. */
  private assignKey(target: PySubscript, value: State, mod: PyModuleInfo, env: Env, line: number): boolean {
    const name = getDottedName(target.value);
    const key = extractConstString(target.slice);
    if (!name || !key) return false;
    const before = env.get(name);
    const step: TaintStep = { role: 'propagator', label: `Assigned to \`${name}[${key}]\``, file: mod.file, line, snippet: getPySnippet(mod.parsed.lines, line) };
    const held = value && cloneTaint(value, step);
    if (held) env.set(`${name}[${key}]`, held);
    else env.delete(`${name}[${key}]`);
    if (!before) {
      if (held) env.set(name, { ...keyed(new Map([[key, held]]))!, bare: held.bare });
      return true;
    }
    const fields = before.fields && new Map(before.fields).set(key, held);
    if (fields && ![...fields.values()].some(Boolean)) return env.delete(name);
    const cleanFields = new Set(before.cleanFields);
    if (held) cleanFields.delete(key);
    else cleanFields.add(key);
    env.set(name, { ...cloneTaint(mergeTaint(before, held)!), fields, cleanFields });
    return true;
  }

  /** The value of an expression; null for an object that only carries input in its attributes. */
  private evalExpr(node: PyAstNode | null | undefined, mod: PyModuleInfo, fn: PyFunctionSymbol, env: Env, ctx: FlowContext): State {
    return valueOf(this.evalRaw(node, mod, fn, env, ctx));
  }

  private evalRaw(
    node: PyAstNode | null | undefined,
    mod: PyModuleInfo,
    fn: PyFunctionSymbol,
    env: Map<string, PyTaintState>,
    ctx: FlowContext,
  ): PyTaintState | null {
    if (!node) return null;
    const line = node.lineno || fn.line;

    // 1. Check direct framework request source expressions first
    const sourceTaint = this.detectDirectSource(node, mod, fn, line, ctx.requestNames);
    if (sourceTaint) {
      this.requestSourcesSeen++;
      return sourceTaint;
    }

    switch (node._type) {
      case 'Constant':
        return null;

      case 'Name': {
        const id = (node as PyName).id;
        return this.objectState(id, env, this.classOfLocal(id, mod, fn)) || (mod.topLevelAssigns.has(id) ? this.moduleState.get(`${mod.file}::${id}`) ?? null : null);
      }

      case 'Attribute': {
        const dotted = getDottedName(node);
        if (dotted && env.has(dotted)) return env.get(dotted)!;
        const attrNode = node as { value: PyAstNode; attr: string };
        const slot = this.requestState.size ? this.requestSlot(node, mod, ctx.requestNames) : null;
        if (slot) return this.requestState.get(slot) ?? null;
        const owner = this.evalRaw(attrNode.value, mod, fn, env, ctx);
        const getter = owner?.bare ? this.findMethod(owner.objectClass, attrNode.attr) : undefined;
        if (getter?.decorators.some((d) => /property$/.test(d.rawName))) return this.evalRaw(methodCall(attrNode.value, attrNode.attr), mod, fn, env, ctx);
        const baseTaint = owner && this.fieldOf(owner, attrNode.attr);
        if (!baseTaint || owner.bare) return baseTaint;
        // `Path(x).name` drops every directory component.
        if (attrNode.attr === 'name' && attrNode.value._type === 'Call' && /(?:^|\.)(?:Pure)?(?:Posix)?Path$/.test(getDottedName((attrNode.value as PyCall).func) || '')) {
          return withSanitizer(baseTaint, 'path_basename');
        }
        if (attrNode.attr === 'filename') {
          const copy = cloneTaint(baseTaint);
          copy.isUploadFilename = true;
          return copy;
        }
        return baseTaint;
      }

      case 'Subscript': {
        const sub = node as PySubscript;
        if (this.isConstantTable(sub.value, mod, env)) return null;
        const slot = this.requestState.size ? this.requestSlot(node, mod, ctx.requestNames) : null;
        if (slot && this.requestState.has(slot)) return this.requestState.get(slot)!;
        const baseDotted = getDottedName(sub.value);
        const keyStr = extractConstString(sub.slice);
        if (baseDotted && keyStr && env.has(`${baseDotted}[${keyStr}]`)) {
          return env.get(`${baseDotted}[${keyStr}]`)!;
        }
        const whole = this.evalRaw(sub.value, mod, fn, env, ctx);
        this.evalExpr(sub.slice, mod, fn, env, ctx);
        const index = constIndex(sub.slice);
        const place = index === null || !whole?.positions ? undefined : whole.positions.at(index);
        if (place !== undefined) return place;
        // Any key may be asked for here, so nothing is known about the keys of what comes back.
        const baseTaint = whole && (keyStr ? this.fieldOf(whole, keyStr, true) : index === null && !whole.bare ? flat(whole) : whole);
        if (baseTaint) {
          // Subscripting a JSON dict for a scalar value drops `isStructuredDict` unless value itself is dict
          const copy = cloneTaint(baseTaint);
          // Cutting the start off can turn `/x` into anything.
          if (sub.slice?._type === 'Slice') copy.sanitizers.delete('url_allowlist');
          if (sub.value._type === 'Call' && /(?:^|\.)splitext$/.test(getDottedName((sub.value as PyCall).func) || '') && /^(?:1|-1)$/.test(getPySnippet(mod.parsed.lines, line).match(/splitext\(.*\)\[(-?\d)\]/)?.[1] ?? '')) copy.sanitizers.add('path_basename');
          if (keyStr && /^(?:id|name|email|user|username|code|token|status|slug|title)$/i.test(keyStr)) {
            copy.isStructuredDict = false;
          }
          return copy;
        }
        return null;
      }

      case 'Await':
        return this.evalRaw((node as PyAwait).value, mod, fn, env, ctx);

      case 'Yield':
      case 'YieldFrom': {
        const given = this.evalRaw((node as unknown as { value?: PyAstNode }).value, mod, fn, env, ctx);
        if (given && ctx.out) ctx.out.value = mergeTaint(ctx.out.value, given);
        return null;
      }

      // `retry(lambda: fetch(url))`: whoever calls it, the body sees the variables of this function.
      case 'Lambda': {
        const inner = cloneEnv(env);
        for (const p of (node as PyLambda).args.args || []) inner.delete(p.arg);
        this.evalExpr((node as PyLambda).body, mod, fn, inner, ctx);
        return null;
      }

      case 'NamedExpr': {
        const ne = node as PyNamedExpr;
        const t = this.evalRaw(ne.value, mod, fn, env, ctx);
        this.assignTarget(ne.target, t, mod, env, line);
        return t;
      }

      case 'JoinedStr': {
        const js = node as PyJoinedStr;
        let combined: PyTaintState | null = null;
        const leadingConst =
          js.values[0]?._type === 'Constant' ? extractConstString(js.values[0]) || '' : '';
        // `f"{API_BASE}/items/{id}"`: the host comes from the project, whatever follows the slash.
        const ownBase = js.values[0]?._type === 'FormattedValue' && /^[/?#]/.test(extractConstString(js.values[1]) || '') &&
          !this.evalExpr((js.values[0] as PyFormattedValue).value, mod, fn, env, ctx);
        const hasFixedUrlPrefix = ownBase || /^https?:\/\/[a-z0-9.-]+(?::\d+)?\//i.test(leadingConst);
        let constSqlFragment = '';

        for (const part of js.values || []) {
          if (part._type === 'Constant') {
            constSqlFragment += extractConstString(part) || '';
          } else if (part._type === 'FormattedValue') {
            let partTaint = this.evalExpr((part as PyFormattedValue).value, mod, fn, env, ctx);
            // `f"{host_id}.json"` with no separator in the value names a file in the directory it is joined to.
            if (partTaint?.sanitizers.has('path_segment') && /^\.\w/.test(extractConstString(js.values[js.values.indexOf(part) + 1]) || '')) partTaint = withSanitizer(partTaint, 'path_confined');
            if (partTaint) {
              combined = mergeTaint(combined, partTaint);
            }
          }
        }
        if (combined && (hasFixedUrlPrefix || isSqlStringLiteral(constSqlFragment))) {
          combined = cloneTaint(combined);
          if (hasFixedUrlPrefix) combined.isFixedHostUrl = true;
          if (isSqlStringLiteral(constSqlFragment)) combined.hasSqlKeyword = true;
        }
        if (combined && RELATIVE_URL_PREFIX.test(leadingConst)) combined = withSanitizer(combined, 'url_allowlist');
        if (combined && looksLikeHtmlTemplate(constSqlFragment)) {
          combined = cloneTaint(combined);
          combined.hasHtml = true;
        }
        return flat(combined);
      }

      case 'BinOp': {
        const bo = node as PyBinOp;
        const leftT = this.evalExpr(bo.left, mod, fn, env, ctx);
        const given = this.evalExpr(bo.right, mod, fn, env, ctx);
        const leftLit = this.resolveConstString(bo.left, mod, ctx.constStrings) || '';
        const rightT = bo.op === 'Mod' ? this.namedParts(given, leftLit) : given;
        const merged = flat(mergeTaint(leftT, rightT));
        if (merged) {
          const rightLit = this.resolveConstString(bo.right, mod, ctx.constStrings) || '';
          const isFixedUrl = /^https?:\/\/[a-z0-9.-]+(?::\d+)?\//i.test(leftLit);
          const hasSql = isSqlStringLiteral(leftLit) || isSqlStringLiteral(rightLit);
          const hasHtml = looksLikeHtmlTemplate(leftLit) || looksLikeHtmlTemplate(rightLit);
          const numericOnly = bo.op === 'Mod' && leftLit.includes('%') && NUMERIC_ONLY_FORMAT.test(leftLit);
          // What follows a path and a `?` cannot change where the URL points.
          const leftEnd = bo.left._type === 'BinOp' ? extractConstString((bo.left as PyBinOp).right) || '' : '';
          const relative = bo.op === 'Add' ? RELATIVE_URL_PREFIX.test(leftLit) || (!!leftT?.sanitizers.has('url_allowlist') && /[/?#]/.test(leftEnd))
            : bo.op === 'Mod' && RELATIVE_URL_FORMAT.test(leftLit);
          if (bo.op === 'Add' && leftT?.isFixedHostUrl) merged.isFixedHostUrl = true;
          if (isFixedUrl || hasSql || hasHtml || numericOnly || relative) {
            const copy = cloneTaint(merged);
            if (numericOnly) copy.sanitizers.add('int_cast');
            if (relative) copy.sanitizers.add('url_allowlist');
            if (isFixedUrl) copy.isFixedHostUrl = true;
            if (hasSql) copy.hasSqlKeyword = true;
            if (hasHtml) copy.hasHtml = true;
            return copy;
          }
        }
        return merged;
      }

      case 'BoolOp': {
        let acc: PyTaintState | null = null;
        for (const v of (node as PyBoolOp).values || []) {
          acc = mergeTaint(acc, this.evalExpr(v, mod, fn, env, ctx));
        }
        return acc;
      }

      case 'IfExp': {
        const ie = node as PyIfExp;
        this.evalExpr(ie.test, mod, fn, env, ctx);
        const bT = this.evalExpr(ie.body, mod, fn, env, ctx);
        const eT = this.evalExpr(ie.orelse, mod, fn, env, ctx);
        return mergeTaint(bT, eT);
      }

      case 'List':
      case 'Tuple':
      case 'Set': {
        const parts = ((node as PyListOrTuple).elts || []).map((el) => this.evalExpr(el, mod, fn, env, ctx));
        const acc = parts.reduce<PyTaintState | null>((all, t) => mergeTaint(all, t), null);
        if (node._type === 'Tuple' && !(node as PyListOrTuple).elts.some((e) => e._type === 'Starred')) return acc && { ...cloneTaint(acc), positions: parts };
        return acc && { ...acc, positions: undefined };
      }

      case 'Dict': {
        const d = node as PyDict;
        let acc: PyTaintState | null = null;
        // `{"host": h, **defaults}`: known as long as every part names its keys.
        let fields: Map<string, State> | undefined = new Map();
        for (let i = 0; i < (d.values || []).length; i++) {
          const kNode = d.keys?.[i];
          const kT = kNode ? this.evalExpr(kNode, mod, fn, env, ctx) : null;
          const held = this.evalRaw(d.values[i], mod, fn, env, ctx);
          const vT = valueOf(held);
          const keyLit = kNode ? extractConstString(kNode) : null;
          if (keyLit !== null) fields?.set(keyLit, held);
          else if (!kNode && held?.fields) held.fields.forEach((t, k) => fields?.set(k, t));
          else if (kT || held) fields = undefined;
          if (kT) acc = mergeTaint(acc, kT);
          if (vT) {
            const copy = cloneTaint(vT);
            // Only mark as structured NoSQL operator dict if key is `$where` or value is itself a raw dict
            if (keyLit === '$where') copy.isStructuredDict = true;
            acc = mergeTaint(acc, copy);
          }
        }
        if (acc) return { ...cloneTaint(acc), fields, positions: undefined, objectClass: undefined, cleanFields: undefined };
        const objects = fields ? keyed(fields) : null;
        return objects && { ...objects, bare: true };
      }

      case 'ListComp':
      case 'SetComp':
      case 'GeneratorExp': {
        const lc = node as PyListComp;
        const localEnv = cloneEnv(env);
        for (const gen of lc.generators || []) {
          const it = this.evalExpr(gen.iter, mod, fn, localEnv, ctx);
          if (it) this.assignTarget(gen.target, { ...it, positions: undefined }, mod, localEnv, line);
          for (const test of gen.ifs || []) applyGuardEffects(localEnv, inspectGuardCondition(test, (n) => this.isConstantCollection(n, mod, localEnv, 0, fn)), true);
        }
        return this.evalExpr(lc.elt, mod, fn, localEnv, ctx);
      }

      case 'DictComp': {
        const dc = node as PyDictComp;
        const localEnv = cloneEnv(env);
        for (const gen of dc.generators || []) {
          const it = this.evalExpr(gen.iter, mod, fn, localEnv, ctx);
          if (it) this.assignTarget(gen.target, { ...it, positions: undefined }, mod, localEnv, line);
          for (const test of gen.ifs || []) applyGuardEffects(localEnv, inspectGuardCondition(test, (n) => this.isConstantCollection(n, mod, localEnv, 0, fn)), true);
        }
        const key = this.evalExpr(dc.key, mod, fn, localEnv, ctx);
        const built = mergeTaint(key, this.evalExpr(dc.value, mod, fn, localEnv, ctx));
        return built && { ...cloneTaint(flat(built)!), safeKeys: !key || key.sanitizers.has('strict_allowlist') };
      }

      case 'Call':
        return this.evalCall(node as PyCall, mod, fn, env, ctx);

      // `if (value := request.args.get("q")) is None:` binds inside the comparison.
      case 'Compare': {
        const cmp = node as PyCompare;
        this.evalExpr(cmp.left, mod, fn, env, ctx);
        for (const c of cmp.comparators || []) this.evalExpr(c, mod, fn, env, ctx);
        return null;
      }

      case 'UnaryOp':
        this.evalExpr((node as PyUnaryOp).operand, mod, fn, env, ctx);
        return null;

      case 'Starred':
        return this.evalExpr((node as unknown as { value: PyAstNode }).value, mod, fn, env, ctx);

      default:
        return null;
    }
  }

  private detectDirectSource(node: PyAstNode, mod: PyModuleInfo, fn: PyFunctionSymbol, line: number, given?: ReadonlySet<string>): PyTaintState | null {
    const source = (label: string) => makeSourceTaint(label, mod.file, line, mod.parsed.lines);
    const read =
      node._type === 'Call'
        ? requestName((node as PyCall).func, mod, given)
        : node._type === 'Attribute'
          ? requestName(node, mod, given)
          : '';
    if (isRequestHandlerClass(mod, fn.className)) {
      if (/^self\.(?:path|headers|requestline)$/.test(read)) return source(`HTTP request \`${read}\``);
      if (/^self\.rfile\.(?:read|readline|readlines)$/.test(read)) return source(`HTTP request body \`${read}()\``);
    }
    if (/^self\.get_(?:(?:query_|body_)?arguments?|cookie)$/.test(read) || /^self\.request\.(?:body|uri|query|path|arguments|query_arguments|body_arguments)$/.test(read)) {
      return source(`HTTP input \`${read}\``);
    }
    // flask-restx / flask-restplus: `api.payload` is the parsed JSON body.
    if (node._type === 'Attribute' && /^(?:\w+\.)?(?:api|ns)\.payload$/.test(read) && Array.from(mod.imports.values()).some((i) => /^flask_rest(?:x|plus)/.test(i.rawModule))) {
      return makeSourceTaint(`HTTP JSON body \`${read}\``, mod.file, line, mod.parsed.lines, { isStructuredDict: true });
    }
    // A value the client put into the session in one request and the code reads back in another.
    if (node._type === 'Call' && /^request\.session\.(?:get|pop)$/.test(read)) {
      const key = extractConstString((node as PyCall).args[0]);
      if (key && /^\w+$/.test(key) && new RegExp(`request\\.session\\[['"]${key}['"]\\]\\s*=\\s*request\\.(?:GET|POST|args|form|values)\\b`).test(mod.parsed.content)) {
        return source(`session value '${key}' copied from the request`);
      }
    }
    if (read === 'cgi.FieldStorage') return source('CGI form `cgi.FieldStorage()`');
    // WSGI: `environ["QUERY_STRING"]`, `environ.get("PATH_INFO")`, `environ["wsgi.input"].read()`
    const environKey =
      read === 'environ.get'
        ? extractConstString((node as PyCall).args[0])
        : node._type === 'Subscript' && getDottedName((node as PySubscript).value) === 'environ'
          ? extractConstString((node as PySubscript).slice)
          : null;
    if (environKey && /^(?:QUERY_STRING|PATH_INFO|HTTP_|wsgi\.input)/.test(environKey)) {
      return source(`WSGI request value \`environ['${environKey}']\``);
    }
    // Handle `request.args.get('x')`, `request.get_json()`, `request.GET.get('x')`, `request.form['x']`, `request.files['f']`, `input()`
    if (node._type === 'Call') {
      const call = node as PyCall;
      const dotted = requestName(call.func, mod, given);

      if (dotted === 'input') {
        return makeSourceTaint('stdin `input()`', mod.file, line, mod.parsed.lines, { certainty: 'potential' });
      }
      if (/^request\.(?:get_json|json)$/.test(dotted)) {
        return makeSourceTaint(`HTTP JSON body \`${dotted}()\``, mod.file, line, mod.parsed.lines, {
          isStructuredDict: true,
        });
      }
      // aiohttp: `await request.post()` / `await request.multipart()`
      if (/^request\.(?:post|multipart|form|stream)$/.test(dotted)) {
        return makeSourceTaint(`HTTP form body \`${dotted}()\``, mod.file, line, mod.parsed.lines);
      }
      if (/^request\.(?:get_data|body)$/.test(dotted)) {
        return makeSourceTaint(`HTTP raw body \`${dotted}()\``, mod.file, line, mod.parsed.lines);
      }
      if (/^request\.files\.(?:get|getlist)$/.test(dotted)) {
        return makeSourceTaint(`Uploaded file \`${dotted}()\``, mod.file, line, mod.parsed.lines, {
          isUploadFilename: true,
        });
      }
      if (/^request\.(?:args|form|values|headers|cookies|GET|POST|META|COOKIES|query_params|data|match_info|query|rel_url\.query|forms|params)\.(?:get|getlist|getall|getone|pop)$/.test(dotted)) {
        const key = extractConstString(call.args[0]);
        const isDict = dotted.startsWith('request.data.');
        return makeSourceTaint(
          `HTTP input \`${dotted}(${key ? `'${key}'` : ''})\``,
          mod.file,
          line,
          mod.parsed.lines,
          { isStructuredDict: isDict },
        );
      }
      if (/^request\.get_json\(\)\.get$/.test(dotted)) {
        const key = extractConstString(call.args[0]);
        return makeSourceTaint(
          `HTTP JSON field \`request.get_json().get(${key ? `'${key}'` : ''})\``,
          mod.file,
          line,
          mod.parsed.lines,
        );
      }
    }

    if (node._type === 'Subscript') {
      const sub = node as PySubscript;
      const base = requestName(sub.value, mod, given);
      const key = extractConstString(sub.slice);
      if (/^request\.(?:files|FILES)$/.test(base)) {
        return makeSourceTaint(`Uploaded file \`${base}[${key || ''}]\``, mod.file, line, mod.parsed.lines, {
          isUploadFilename: true,
        });
      }
      if (/^request\.(?:args|form|values|json|headers|cookies|GET|POST|META|COOKIES|query_params|data|match_info|query|rel_url\.query)$/.test(base)) {
        return makeSourceTaint(`HTTP input \`${base}[${key ? `'${key}'` : ''}]\``, mod.file, line, mod.parsed.lines);
      }
    }

    if (node._type === 'Attribute') {
      const dotted = requestName(node, mod, given);
      if (/^request\.(?:json|data|json_body)$/.test(dotted)) {
        return makeSourceTaint(`HTTP payload \`${dotted}\``, mod.file, line, mod.parsed.lines, {
          isStructuredDict: true,
        });
      }
      if (/^request\.(?:args|form|values|headers|cookies|body|raw_body|GET|POST|META|COOKIES|FILES|files|query_params|full_path|path|url)$/.test(dotted)) {
        const read = makeSourceTaint(`HTTP input \`${dotted}\``, mod.file, line, mod.parsed.lines, {
          isUploadFilename: dotted.endsWith('.files') || dotted.endsWith('.FILES'),
        });
        // The path this request came in on, so a redirect to it stays on this host.
        return /path$/.test(dotted) ? withSanitizer(read, 'url_allowlist') : read;
      }
    }

    return null;
  }

  private evalCall(
    call: PyCall,
    mod: PyModuleInfo,
    fn: PyFunctionSymbol,
    env: Map<string, PyTaintState>,
    ctx: FlowContext,
  ): PyTaintState | null {
    const rawDotted = getDottedName(call.func) || '';
    const resolvedDotted = rawDotted ? this.resolveImportedModuleName(mod, rawDotted) : '';
    // Fallback to Attribute.attr when receiver is a string literal, BinOp, JoinedStr, or Subscript
    // e.g. `"SELECT ... '{}'".format(region)` or `(a + b).format_map(d)`
    const attrFallbackName =
      call.func._type === 'Attribute' ? (call.func as { attr?: string }).attr || '' : '';
    const shortName = (rawDotted ? rawDotted.split('.').pop() : attrFallbackName) || '';
    const line = call.lineno || fn.line;

    // Evaluate all arguments first
    const passed: Passed[] = (call.args || []).map((a) => ({ key: null, value: this.evalRaw(a, mod, fn, env, ctx), node: a }));
    const argTaints: State[] = passed.map((p) => valueOf(p.value));
    const kwTaints = new Map<string, State>();
    for (const kw of call.keywords || []) {
      const value = this.evalRaw(kw.value, mod, fn, env, ctx);
      passed.push({ key: kw.arg || '**', value, node: kw.value });
      kwTaints.set(kw.arg || '**', valueOf(value));
      if (!kw.arg) value?.fields?.forEach((t, k) => { if (!kwTaints.has(k)) kwTaints.set(k, valueOf(t)); });
    }

    // Evaluate receiver taint if method call (e.g. `template.format(tainted)` or `base_path / user_input`)
    const owner = call.func._type === 'Attribute' ? (call.func as unknown as { value: PyAstNode }).value : undefined;
    const receiver = rawDotted.startsWith('super().') ? this.objectState('self', env, this.classOfLocal('self', mod, fn)) : this.evalRaw(owner, mod, fn, env, ctx);
    const receiverTaint = valueOf(receiver);

    const kept = owner ? this.fillContainer(call, shortName, owner, passed, mod, fn, env, line) : undefined;
    if (kept !== undefined) return kept;
    if (/^(?:locals|vars)$/.test(rawDotted) && !call.args.length) return keyed(new Map([...env].filter(([name]) => /^\w+$/.test(name))));
    if (/^[sg]etattr$/.test(rawDotted) && call.args.length > 1) return this.attributeByName(call, passed, mod, fn, env, ctx);

    const payload = argTaints[0] ?? kwTaints.get('source') ?? kwTaints.get('text') ?? null;
    if (payload) this.tracedPayloads.set(call, payload);

    // ── Check All Vulnerability Sinks (Rules A–K) ───────────────────────────
    this.checkAllSinks(call, rawDotted, resolvedDotted, shortName, argTaints, kwTaints, receiverTaint, mod, fn, ctx, env);
    this.checkProtocolSinks(call, rawDotted, resolvedDotted, shortName, argTaints, kwTaints, receiverTaint, mod, fn, ctx.framework, this.resolveConstString(call.args[0], mod, ctx.constStrings) || '');
    if (resolvedDotted === 're.escape') return null;

    if (shortName === 'get' && call.func._type === 'Attribute' && this.isConstantTable((call.func as { value: PyAstNode }).value, mod, env)) {
      return argTaints[1] || null;
    }

    // ── Built-in & Library Sanitizer / Propagator Semantics ─────────────────
    const checked = guardedName(call.args[0]);
    // A conversion that did not raise has checked the text it was given.
    const proven: PySanitizerTag[] = /^(?:int|float)$/.test(rawDotted) || resolvedDotted === 'uuid.UUID' ? ['int_cast'] : /^ipaddress\.ip_\w+$/.test(resolvedDotted) ? ['shell_quote', 'path_basename', 'html_escape'] : [];
    if (checked && env.has(checked)) for (const tag of proven) env.set(checked, withSanitizer(env.get(checked)!, tag));
    // `target.relative_to(base)` raises for a path outside.
    const inside = shortName === 'relative_to' && call.func._type === 'Attribute' ? getDottedName((call.func as unknown as { value: PyAstNode }).value) : null;
    if (inside && env.has(inside)) env.set(inside, withSanitizer(env.get(inside)!, 'path_confined'));
    // Numeric/UUID casts
    if (rawDotted === 'int' || rawDotted === 'float' || rawDotted === 'bool' || resolvedDotted === 'uuid.UUID' || shortName === 'UUID') {
      return argTaints[0] ? withSanitizer(argTaints[0], 'int_cast') : null;
    }
    // `str(x)` coerces dict -> scalar (safe for NoSQL operator injection, preserves taint for SQL/CMDI)
    if (rawDotted === 'str') {
      if (!argTaints[0]) return null;
      const copy = withSanitizer(flat(argTaints[0])!, 'scalar_coerced');
      copy.isStructuredDict = false;
      return copy;
    }
    if (/^re\.(?:match|search|fullmatch|findall)$/.test(resolvedDotted) && argTaints[1] && matchesPlainText(this.resolveConstString(call.args[0], mod, ctx.constStrings) ?? '')) return withSanitizer(argTaints[1], 'strict_allowlist');
    if (resolvedDotted === 're.sub' && argTaints[2]) {
      return cleanedBy(this.resolveConstString(call.args[0], mod, ctx.constStrings) ?? '', extractConstString(call.args[1])).reduce(withSanitizer, argTaints[2]);
    }
    // Nobody has checked a token whose text is only decoded.
    if (/^(?:get_unverified_(?:headers?|claims)|base64url_decode)$/.test(shortName) || this.decodesUnverified(call, resolvedDotted, mod)) return argTaints[0] || null;
    // With the signature checked, the claims are what this server or its issuer wrote.
    if (/(?:^|\.)jwt\.decode$/.test(resolvedDotted)) return null;
    if (resolvedDotted === 'asyncio.gather' && argTaints.some(Boolean)) return { ...cloneTaint(argTaints.reduce(mergeTaint)!), fields: undefined, positions: passed.filter((p) => p.key === null).map((p) => p.value) };
    if (shortName === 'keys' && receiverTaint?.safeKeys) return withSanitizer(receiverTaint, 'strict_allowlist');
    // `shlex.quote(x)`
    if (resolvedDotted === 'shlex.quote' || shortName === 'quote' && resolvedDotted.startsWith('shlex')) {
      return argTaints[0] ? withSanitizer(argTaints[0], 'shell_quote') : null;
    }
    // `os.path.basename(x)` / `ntpath.basename` / `posixpath.basename`
    if (resolvedDotted.endsWith('.basename') || shortName === 'basename') {
      return argTaints[0] ? withSanitizer(argTaints[0], 'path_basename') : null;
    }
    // `werkzeug.utils.secure_filename(x)`
    if (shortName === 'secure_filename') {
      if (!argTaints[0]) return null;
      const copy = withSanitizer(argTaints[0], 'safe_filename');
      copy.sanitizers.add('path_basename');
      return copy;
    }
    // `html.escape(x)` / `markupsafe.escape(x)` / `bleach.clean(x)` / `nh3.clean(x)`
    if (
      resolvedDotted === 'html.escape' ||
      resolvedDotted === 'markupsafe.escape' ||
      resolvedDotted === 'django.utils.html.escape' ||
      resolvedDotted === 'bleach.clean' ||
      resolvedDotted === 'nh3.clean' ||
      shortName === 'escape'
    ) {
      return argTaints[0] ? withSanitizer(argTaints[0], 'html_escape') : null;
    }
    // `json.loads(x)` -> preserves taint and marks as structured dict
    // Serialised text is still the client's; JSON responses built from it are not HTML.
    if (resolvedDotted === 'json.dumps') return argTaints[0] ? withSanitizer(argTaints[0], 'html_escape') : null;
    if (resolvedDotted === 'json.loads' && argTaints[0]) {
      // A dumps/loads round trip gives back the original values, escaping and all.
      const inner = call.args[0]?._type === 'Call' ? (call.args[0] as PyCall) : undefined;
      if (inner && this.resolveImportedModuleName(mod, getDottedName(inner.func) || '') === 'json.dumps') {
        const original = this.evalExpr(inner.args[0], mod, fn, env, ctx);
        if (original) return { ...cloneTaint(original), isStructuredDict: true };
      }
      const copy = cloneTaint(argTaints[0]);
      copy.isStructuredDict = true;
      return copy;
    }
    // `os.path.join(...)` / `Path(...)` / `realpath(...)` / `abspath(...)` / `resolve()`
    if (
      resolvedDotted === 'os.path.join' ||
      resolvedDotted === 'os.path.realpath' ||
      resolvedDotted === 'os.path.abspath' ||
      resolvedDotted === 'os.path.normpath' ||
      resolvedDotted === 'pathlib.Path' ||
      shortName === 'Path' ||
      shortName === 'resolve' ||
      shortName === 'joinpath'
    ) {
      let acc = receiverTaint;
      for (const a of argTaints) acc = mergeTaint(acc, a);
      return acc && /(?:realpath|abspath|normpath|resolve)$/.test(shortName) ? withSanitizer(acc, 'normalized') : acc;
    }
    // Track uploaded file bytes written via `<uploaded_file>.save(dest_path)`
    if (shortName === 'save' && receiverTaint?.isUploadFilename && call.args[0]) {
      const destVar = getDottedName(call.args[0]);
      if (destVar) {
        this.uploadedContentPaths.add(`${fn.id}::${destVar}`);
      }
    }
    // `open(uploaded_file_path)` -> returns a file handle carrying uploaded file content taint
    if ((this.isBuiltinOpen(rawDotted, mod) || resolvedDotted === 'io.open') && call.args[0]) {
      const pathVar = getDottedName(call.args[0]);
      if (pathVar && this.uploadedContentPaths.has(`${fn.id}::${pathVar}`)) {
        const uploadContentTaint = makeSourceTaint(
          `Uploaded file content via \`open(${pathVar})\``,
          mod.file,
          line,
          mod.parsed.lines,
        );
        uploadContentTaint.sanitizers.add('path_confined');
        return uploadContentTaint;
      }
    }
    // Stdlib encoding / decoding / decompression / buffer transforms preserve taint
    if (
      /^base64\.\w*(?:decode|encode)\w*$/.test(resolvedDotted) ||
      /^codecs\.(?:decode|encode)$/.test(resolvedDotted) ||
      resolvedDotted === 'binascii.unhexlify' ||
      resolvedDotted === 'bytes.fromhex' ||
      resolvedDotted === 'zlib.decompress' ||
      resolvedDotted === 'gzip.decompress' ||
      resolvedDotted === 'io.BytesIO' ||
      resolvedDotted === 'io.StringIO' ||
      rawDotted === 'bytes' ||
      rawDotted === 'bytearray' ||
      resolvedDotted === 'urllib.request.Request' ||
      shortName === 'b64decode' ||
      shortName === 'urlsafe_b64decode'
    ) {
      return argTaints[0]
        ? cloneTaint(argTaints[0], {
            role: 'propagator',
            label: `Transformed via \`${rawDotted}()\``,
            file: mod.file,
            line,
            snippet: getPySnippet(mod.parsed.lines, line),
          })
        : null;
    }
    // `task.delay(x)` and `task.apply_async(args=[x])` run the project function with those arguments.
    let queued: PyFunctionSymbol | undefined;
    if (/^(?:delay|apply_async)$/.test(shortName) && rawDotted.includes('.')) {
      const task = resolvePythonCallable(this.graph, mod.file, rawDotted.slice(0, rawDotted.lastIndexOf('.')), fn.className).fn;
      if (task?.decorators.some((d) => /(?:^|\.)(?:shared_)?task$/.test(d.rawName))) {
        queued = task;
        if (shortName === 'apply_async') passed.splice(0, passed.length, ...this.packedArguments(passed, call.args[0], mod, fn, env, ctx));
      }
    }
    // `f = lambda item: ...` then `f(x)`.
    const lambda = call.func._type === 'Name' ? this.lambdaFor(fn, mod, rawDotted) : undefined;
    if (lambda) {
      const inner = cloneEnv(env);
      (lambda.args.args || []).forEach((p, i) => {
        if (argTaints[i]) inner.set(p.arg, argTaints[i]!);
        else inner.delete(p.arg);
      });
      return this.evalExpr(lambda.body, mod, fn, inner, ctx);
    }
    // `Row = namedtuple(...)`: the fields hold whatever was passed in.
    const factory = mod.topLevelAssigns.get(rawDotted)?.value;
    if (factory?._type === 'Call' && /(?:^|\.)namedtuple$/.test(getDottedName((factory as PyCall).func) || '')) {
      return [...argTaints, ...kwTaints.values()].reduce<PyTaintState | null>((acc, t) => mergeTaint(acc, t), null);
    }
    const held = queued ? [] : this.callablesOf(call.func, mod, fn, ctx, true);
    const projectFn = queued ?? held[0] ?? this.calleeOf(call, mod, fn) ?? this.findMethod(receiver?.objectClass, shortName);
    const ctor = !projectFn && rawDotted ? resolvePythonCallable(this.graph, mod.file, rawDotted, fn.className).cls ?? (rawDotted === 'cls' ? this.classOfLocal('self', mod, fn) : undefined) : undefined;
    if (!projectFn && !ctor) {
      const ran = this.runHanded(call, passed, mod, fn, env, ctx);
      if (ran !== undefined) return ran;
    }

    // `cache.get(key)`: the key chooses an entry, it is not what comes back. An HTTP client's `get` answers with what the URL holds.
    if (!projectFn && (shortName === 'get' || shortName === 'pop') && call.func._type === 'Attribute' && !receiverTaint && call.keywords.length === 0 &&
        !/requests|http|client|session|objects|urllib/i.test(`${rawDotted} ${resolvedDotted}`)) return argTaints[1] || null;

    // String & stream methods: `.format(...)`, `.format_map(...)`, `.join(...)`, `.strip()`, `.read()`, `.getvalue()`, etc.
    if (!projectFn && (
      shortName === 'format' ||
      shortName === 'format_map' ||
      shortName === 'join' ||
      shortName === 'strip' ||
      shortName === 'lstrip' ||
      shortName === 'rstrip' ||
      shortName === 'lower' ||
      shortName === 'upper' ||
      shortName === 'replace' ||
      shortName === 'encode' ||
      shortName === 'decode' ||
      shortName === 'get' ||
      shortName === 'pop' ||
      shortName === 'read' ||
      shortName === 'readline' ||
      shortName === 'readlines' ||
      shortName === 'getvalue' ||
      shortName === 'substitute' ||
      shortName === 'safe_substitute' ||
      shortName === 'mogrify'
    )) {
      const readKey = /^(?:get|pop)$/.test(shortName) && receiverTaint ? extractConstString(call.args[0]) : null;
      if (readKey) return mergeTaint(this.fieldOf(receiverTaint!, readKey, true), argTaints[1] ?? null);
      const text = /^format/.test(shortName) && owner ? this.resolveConstString(owner, mod, ctx.constStrings) || '' : '';
      let acc = receiverTaint;
      for (const a of argTaints) acc = mergeTaint(acc, text && shortName === 'format_map' ? this.namedParts(a, text) : a);
      for (const p of passed) if (p.key) acc = mergeTaint(acc, p.key === '**' && text ? this.namedParts(valueOf(p.value), text) : valueOf(p.value));
      acc = flat(acc);
      if (acc && (shortName === 'format' || shortName === 'format_map') && call.func._type === 'Attribute') {
        const tmplLit =
          this.resolveConstString((call.func as { value: PyAstNode }).value, mod, ctx.constStrings) || '';
        // An upper-case template is configuration: `settings.ICON_URL.format(domain=...)`.
        const setting = !receiverTaint && /(?:^|\.)[A-Z][A-Z0-9_]+$/.test(getDottedName((call.func as { value: PyAstNode }).value) || '') && !tmplLit;
        const isFixedUrl = setting || /^https?:\/\/[a-z0-9.-]+(?::\d+)?\//i.test(tmplLit);
        if (RELATIVE_URL_FORMAT.test(tmplLit)) acc = withSanitizer(acc, 'url_allowlist');
        const hasSql = isSqlStringLiteral(tmplLit);
        const hasHtml = looksLikeHtmlTemplate(tmplLit);
        if (isFixedUrl || hasSql || hasHtml) {
          acc = cloneTaint(acc);
          if (isFixedUrl) acc.isFixedHostUrl = true;
          if (hasSql) acc.hasSqlKeyword = true;
          if (hasHtml) acc.hasHtml = true;
        }
      }
      return acc;
    }
    // Parsing, splitting and container helpers keep attacker control
    // (e.g. `parse_qs(urlparse(self.path).query)`, `re.finditer(...)`, `match.group(1)`).
    if (!projectFn && PROPAGATING_CALLS.has(shortName)) {
      let acc = receiverTaint;
      for (const a of argTaints) acc = mergeTaint(acc, a);
      if (/^(?:dict|SimpleNamespace|OrderedDict|MultiDict|defaultdict)$/.test(shortName) && kwTaints.size) {
        const named = keyed(new Map([...(acc?.fields ?? []), ...kwTaints].filter(([k]) => k !== '**')));
        const spread = passed.find((p) => p.key === '**' && !p.value?.fields)?.value ?? null;
        acc = (acc && !acc.fields) || spread ? flat(mergeTaint(mergeTaint(acc, spread), named)) : named;
      }
      if (!KEEPS_KEYS.test(shortName)) acc = flat(acc);
      else if (acc?.positions) acc = { ...acc, positions: undefined };
      // `%2F` turns into a separator here.
      if (acc && /unquote|decode/.test(shortName)) (acc = cloneTaint(acc)).sanitizers.delete('path_segment');
      return acc;
    }

    // `sqlalchemy.text(query)` -> returns tainted SQL expression (sink checked inside checkAllSinks too)
    if (!projectFn && (resolvedDotted === 'sqlalchemy.text' || shortName === 'text' && mod.imports.has('text'))) {
      return argTaints[0] || null;
    }

    // What a command or expression built from the input prints is the caller's to choose.
    if (!projectFn && (rawDotted === 'eval' || /^subprocess\.(?:Popen|run|check_output|getoutput)$|^os\.popen$/.test(resolvedDotted)) && argTaints[0]
      && !(['shell_quote', 'int_cast', 'strict_allowlist'] as PySanitizerTag[]).some((tag) => argTaints[0]!.sanitizers.has(tag))) {
      return { ...cloneTaint(argTaints[0]), certainty: 'potential', isStructuredDict: false, hasHtml: undefined };
    }

    // ── Inter-Procedural Cross-File Call Resolution ─────────────────────────
    const anyArgTainted =
      argTaints.some((t) => t !== null) || Array.from(kwTaints.values()).some((t) => t !== null);

    const found = projectFn;
    // `self.params()` passes nothing in, yet hands request data back.
    const readsRequest = !!found && this.readsInput(found);
    if (ctor) return this.construct(ctor, passed, mod, fn, env, ctx, line);

    const wrapper = found && found.id !== fn.id ? this.sinkWrapper(found) : null;
    if (wrapper) {
      const name = found!.params.filter((p) => p !== 'self' && p !== 'cls')[wrapper.index];
      const taint = argTaints[wrapper.index] ?? kwTaints.get(name) ?? null;
      const safe = ['int_cast', 'strict_allowlist', ...(wrapper.family === 'command-injection' ? ['shell_quote'] : []), ...(wrapper.family === 'ssrf' ? ['url_allowlist'] : [])] as PySanitizerTag[];
      if (taint && !safe.some((tag) => taint.sanitizers.has(tag)) && !(wrapper.family === 'ssrf' && taint.isFixedHostUrl)) {
        this.emitSink(wrapper.ruleId, wrapper.family, wrapper.category, wrapper.cwe, wrapper.severity, `${rawDotted}()`, taint, mod, line, ctx.framework, wrapper.fix);
        if (wrapper.family === 'command-injection') this.checkCommandFetch(call.args[wrapper.index], taint, `${rawDotted}()`, mod, line, ctx.framework);
      }
    }

    // A function defined inside this one reads its variables without being passed them.
    const closure = !!found && env.size > 0 && found.file === mod.file && found.id !== fn.id && this.isNestedIn(found, fn);
    // A getter over a module-level container some other function filled with request data.
    const readsShared = !!found && ((this.moduleState.size > 0 && this.mentions(found, this.moduleState)) || this.readsRequestState(found));
    const handsRequest = passed.some((p) => this.isRequest(p.node, mod, ctx));
    if (found && (anyArgTainted || passed.some((p) => p.value) || receiver || readsRequest || closure || readsShared || handsRequest)) {
      const nothingPassed = !closure && !readsShared && !handsRequest && !receiver && !passed.some((p) => p.value) && found.params[0] !== 'self';
      const known = nothingPassed ? this.sourceResults.get(found.id) : undefined;
      if (known) return known.value && cloneTaint(known.value);
      const self = owner && rawDotted.startsWith('super().') ? 'self' : getDottedName(owner);
      let result: State = null;
      for (const target of held.length ? held : [found]) {
        result = mergeTaint(result, this.invoke(target, passed, receiver, self && !/\(\)/.test(self) ? self : null, closure, mod, fn, line, env, ctx));
      }
      if (nothingPassed && !ctx.raised && !ctx.callStack.has(found.id)) this.sourceResults.set(found.id, { value: result });
      return result;
    }

    return null;
  }

  /** What functions without arguments hand back from the request: the same at every call. */
  private readonly sourceResults = new Map<string, { value: State }>();

  /** Runs a project function with the arguments of this call and puts back what a method did to its object. */
  private invoke(callee: PyFunctionSymbol, passed: Passed[], receiver: State, self: string | null, closure: boolean, mod: PyModuleInfo, fn: PyFunctionSymbol, line: number, env: Env, ctx: FlowContext): State {
    if (ctx.depth >= MAX_CALL_DEPTH) {
      this.flowsSkippedDueToBudgets++;
      this.budgetExhaustionReasons.add(
        `Python inter-procedural call depth cap (${MAX_CALL_DEPTH}) reached at ${callee.qualifiedName}.`,
      );
      return passed.map((p) => valueOf(p.value)).find(Boolean) || valueOf(receiver);
    }
    if (ctx.callStack.has(callee.id)) return null;
    if (callee.file !== mod.file) {
      if (this.crossFileFlowsFollowed >= MAX_CROSS_FILE_FLOWS) {
        this.flowsSkippedDueToBudgets++;
        this.budgetExhaustionReasons.add(`Python cross-file flow budget (${MAX_CROSS_FILE_FLOWS}) reached.`);
        return null;
      }
      this.crossFileFlowsFollowed++;
    }
    const calleeEnv: Env = closure ? cloneEnv(env) : new Map();
    if (closure) for (const p of callee.params) calleeEnv.delete(p);
    const isMethod = callee.params[0] === 'self';
    if (isMethod && receiver?.bare) calleeEnv.set('self', receiver);
    else if (receiver?.objectClass) walkPyAst(callee.node, (n) => {
      const d = n._type === 'Attribute' ? getDottedName(n) || '' : '';
      const held = /^self\.\w+$/.test(d) ? this.fieldOf(receiver, d.slice(5)) : null;
      if (held) calleeEnv.set(d, held);
    });
    const { callables, requestNames } = this.bindArguments(callee, passed, calleeEnv, mod, fn, line, ctx);
    const returned = this.analyzeFunctionBody(callee, calleeEnv, {
      framework: ctx.framework,
      depth: ctx.depth + 1,
      callStack: new Set(ctx.callStack).add(callee.id),
      isRouteEntry: false,
      urlSourceVars: new Map(),
      constStrings: new Map(),
      callables,
      requestNames,
      raised: ctx.raised,
    });
    if (isMethod && self && (!receiver || receiver.bare)) {
      const cls = this.graph.modules.get(callee.file)?.classes.get(callee.className ?? '');
      this.storeObject(self, env, this.objectState('self', calleeEnv, receiver?.objectClass ?? cls));
    }
    if (!closure) this.markLookedUp(callee, passed, env);
    // `text("order", valid_values=["asc", "desc"])`, where the function refuses what is not in that list.
    const listed = returned && passed.find((p) => p.key && p.node && this.isConstantCollection(p.node, mod, env, 0, fn) && this.refusesOthers(callee, p.key));
    return listed ? withSanitizer(returned!, 'strict_allowlist') : returned;
  }

  /** `job.kind = KINDS[job.kind]` in a function the object was handed to: afterwards the field holds one of the listed values. */
  private markLookedUp(callee: PyFunctionSymbol, passed: Passed[], env: Env): void {
    const method = /^(?:self|cls)$/.test(callee.params[0] ?? '') ? 1 : 0;
    for (const stmt of callee.node.body) {
      if (stmt._type !== 'Assign' || (stmt as PyAssign).value._type !== 'Subscript') continue;
      const table = (stmt as PyAssign).value as PySubscript;
      const field = getDottedName(table.slice);
      const [param, attr, ...more] = field?.split('.') ?? [];
      if (!attr || more.length || !(stmt as PyAssign).targets.some((t) => getDottedName(t) === field) || pathRoot(table.value) === param) continue;
      const at = callee.params.indexOf(param) - method;
      const name = getDottedName((passed.find((p) => p.key === param) ?? passed.filter((p) => !p.key)[at])?.node);
      const state = at >= 0 && name ? env.get(name) : undefined;
      if (!state) continue;
      env.set(name!, { ...cloneTaint(state), cleanFields: new Set([...(state.cleanFields ?? []), attr]) });
      env.delete(`${name}.${attr}`);
    }
  }

  /** `if value not in choices: raise`, with `choices` a parameter. */
  private refusesOthers(callee: PyFunctionSymbol, param: string): boolean {
    let refuses = false;
    walkPyAst(callee.node, (n) => {
      if (n._type !== 'If' || (n as PyIf).body[0]?._type !== 'Raise') return;
      walkPyAst((n as PyIf).test, (t) => {
        if (t._type === 'Compare' && (t as PyCompare).ops[0] === 'NotIn' && getDottedName((t as PyCompare).comparators[0]) === param) refuses = true;
      });
    });
    return refuses;
  }

  /** Python's own rules for which argument lands in which parameter, `*` and `**` on both sides included. */
  private bindArguments(callee: PyFunctionSymbol, passed: Passed[], env: Env, mod: PyModuleInfo, fn: PyFunctionSymbol, line: number, ctx: FlowContext): { callables: Map<string, PyFunctionSymbol[]>; requestNames: Set<string> } {
    const { posonlyargs = [], args = [], kwonlyargs = [], vararg, kwarg } = callee.node.args;
    const positional = [...posonlyargs, ...args].map((a) => a.arg);
    if (/^(?:self|cls)$/.test(positional[0] ?? '')) positional.shift();
    const callables = new Map<string, PyFunctionSymbol[]>();
    const requestNames = new Set<string>();
    const given = new Set<string>();
    const rest: State[] = [];
    let anyNumber = false;
    const put = (name: string, value: State, node?: PyAstNode) => {
      given.add(name);
      const step: TaintStep = { role: 'propagator', label: `Passed as \`${name}\` to \`${callee.qualifiedName}\``, file: mod.file, line, snippet: getPySnippet(mod.parsed.lines, line) };
      if (value) env.set(name, cloneTaint(value, step));
      else env.delete(name);
      const functions = node ? this.callablesOf(node, mod, fn, ctx) : [];
      if (functions.length) callables.set(name, functions);
      if (this.isRequest(node, mod, ctx)) requestNames.add(name);
    };
    let at = 0;
    const next = (value: State, node?: PyAstNode) => (at < positional.length ? put(positional[at++], value, node) : void rest.push(value));
    const extra = new Map<string, State>();
    for (const p of passed) {
      if (p.key === '**') continue;
      if (p.key) {
        if (positional.includes(p.key) || kwonlyargs.some((a) => a.arg === p.key)) put(p.key, p.value, p.node);
        else extra.set(p.key, p.value);
      } else if (p.node?._type !== 'Starred') next(p.value, p.node);
      else if (p.value?.positions) p.value.positions.forEach((t) => next(t));
      else if (p.value) {
        // `f(*words)`: how many there are is not known, so each remaining parameter may get one.
        anyNumber = true;
        while (at < positional.length) next(flat(p.value));
        rest.push(flat(p.value));
      }
    }
    let open: State = null;
    for (const { key, value } of passed) {
      if (key !== '**' || !value) continue;
      for (const name of [...positional, ...kwonlyargs.map((a) => a.arg)]) {
        const part = given.has(name) ? null : this.fieldOf(value, name, true);
        if (part) put(name, part);
      }
      if (value.fields) value.fields.forEach((t, k) => { if (!given.has(k)) extra.set(k, t); });
      else open = mergeTaint(open, value);
    }
    const tail = rest.reduce<State>(mergeTaint, null);
    if (vararg && tail) put(vararg.arg, { ...cloneTaint(flat(tail)!), positions: anyNumber ? undefined : rest });
    const named = keyed(extra);
    if (kwarg && (open || named)) put(kwarg.arg, open ? flat(mergeTaint(open, named)) : named);
    return { callables, requestNames };
  }

  /** `args=(x,)` and `kwargs={...}` of a thread or a queued task, as the call they stand for. */
  private packedArguments(passed: Passed[], first: PyAstNode | undefined, mod: PyModuleInfo, fn: PyFunctionSymbol, env: Env, ctx: FlowContext): Passed[] {
    const list = passed.find((p) => p.key === 'args')?.node ?? first;
    const elements = list?._type === 'List' || list?._type === 'Tuple' ? (list as PyListOrTuple).elts : null;
    const kwargs = passed.find((p) => p.key === 'kwargs')?.value;
    const positional: Passed[] = elements
      ? elements.map((node) => ({ key: null, value: this.evalRaw(node, mod, fn, env, ctx), node }))
      : list ? [{ key: null, value: this.evalRaw(list, mod, fn, env, ctx), node: { _type: 'Starred', value: list } as unknown as PyAstNode }] : [];
    return kwargs ? [...positional, { key: '**', value: kwargs }] : positional;
  }

  /** `pool.submit(fetch, url)`, `Thread(target=ping, args=(host,))`, `tasks.add_task(...)`: a library calls the function with what follows it. */
  private runHanded(call: PyCall, passed: Passed[], mod: PyModuleInfo, fn: PyFunctionSymbol, env: Env, ctx: FlowContext): State | undefined {
    const target = passed.find((p) => p.key === 'target' || p.key === 'func');
    const at = target ? -1 : passed.findIndex((p) => p.key === null && this.callablesOf(p.node, mod, fn, ctx).length > 0);
    if (!target && at < 0) return undefined;
    const handed = target ? this.packedArguments(passed, undefined, mod, fn, env, ctx) : passed.slice(at + 1);
    if (!handed.some((p) => p.value)) return undefined;
    let result: State = null;
    for (const callee of this.callablesOf((target ?? passed[at]).node, mod, fn, ctx)) result = mergeTaint(result, this.invoke(callee, handed, null, null, false, mod, fn, call.lineno || fn.line, env, ctx));
    return result;
  }

  private readonly ownNames = new WeakMap<PyFunctionSymbol, Set<string>>();

  /** The project functions an expression may stand for. `asCall` leaves plain names to the normal lookup. */
  private callablesOf(node: PyAstNode | undefined, mod: PyModuleInfo, fn: PyFunctionSymbol, ctx: FlowContext, asCall = false): PyFunctionSymbol[] {
    if (node?._type === 'Name' || node?._type === 'Attribute') {
      const name = getDottedName(node) || '';
      const held = ctx.callables?.get(name);
      if (held || asCall) return held ?? [];
      let own = this.ownNames.get(fn);
      if (!own) {
        own = new Set(fn.params);
        walkPyAst(fn.node, (n) => { if (n._type === 'Assign') for (const t of (n as PyAssign).targets) for (const id of extractTargetIdentifiers(t)) own!.add(id); });
        this.ownNames.set(fn, own);
      }
      const found = own.has(name) ? undefined : resolvePythonCallable(this.graph, mod.file, name, fn.className).fn;
      return found ? [found] : [];
    }
    // `ACTIONS[name]` and `ACTIONS.get(name)` on a table of functions.
    const read = node?._type === 'Call' && (node as PyCall).func._type === 'Attribute' && ((node as PyCall).func as { attr?: string }).attr === 'get'
      ? { value: ((node as PyCall).func as unknown as { value: PyAstNode }).value, slice: (node as PyCall).args[0] }
      : node?._type === 'Subscript' ? (node as PySubscript) : null;
    if (read?.value._type !== 'Name') return [];
    const table = mod.topLevelAssigns.get((read.value as PyName).id)?.value;
    if (table?._type !== 'Dict') return [];
    const key = extractConstString(read.slice);
    const { keys, values } = table as PyDict;
    return values.filter((_, i) => !key || extractConstString(keys[i]) === key).slice(0, 12).flatMap((v) => (v._type === 'Name' ? resolvePythonCallable(this.graph, mod.file, (v as PyName).id).fn ?? [] : []));
  }

  private isRequest(node: PyAstNode | undefined, mod: PyModuleInfo, ctx: FlowContext): boolean {
    const name = node && (node._type === 'Name' || node._type === 'Attribute') ? getDottedName(node) || '' : '';
    return name === 'request' || name === 'self.request' || !!ctx.requestNames?.has(name) || (!!name && mod.imports.get(name)?.importedName === 'request');
  }

  private readsRequestState(fn: PyFunctionSymbol): boolean {
    const mod = this.requestState.size ? this.graph.modules.get(fn.file) : undefined;
    let found = false;
    if (mod) walkPyAst(fn.node, (n) => {
      const slot = n._type === 'Attribute' || n._type === 'Subscript' ? this.requestSlot(n, mod) : null;
      if (slot && this.requestState.has(slot)) found = true;
      return !found;
    });
    return found;
  }

  /** The keys a format text names, when the keys of the value are known. */
  private namedParts(t: State, text: string): State {
    const names = t?.fields ? placeholders(text) : [];
    return names.length ? names.reduce<State>((acc, name) => mergeTaint(acc, valueOf(this.fieldOf(t!, name, true))), null) : t;
  }

  /** `cmd.append(host)`, `q.put(url)`, `opts.setdefault("host", h)`. Returns a value when the call itself has one. */
  private fillContainer(call: PyCall, shortName: string, owner: PyAstNode, passed: Passed[], mod: PyModuleInfo, fn: PyFunctionSymbol, env: Env, line: number): State | undefined {
    if (!/^(?:append|appendleft|extend|insert|write|update|setdefault|add|put|put_nowait)$/.test(shortName)) return undefined;
    const container = getDottedName(owner);
    if (!container) return undefined;
    // `session.add(row)` and `client.put(url)` fill nothing that is read back.
    if (/^(?:add|put)/.test(shortName) && !/Queue$/.test(this.localTypesOf(fn).get(container) ?? mod.instanceTypes.get(container) ?? '') &&
        !this.assignedValue(fn, container, (n) => n?._type === 'Set' || (n?._type === 'Call' && /^(?:set|deque)$/.test(getDottedName((n as PyCall).func)?.split('.').pop() || '')))) return undefined;
    const plain = passed.filter((p) => p.key === null);
    const key = shortName === 'setdefault' ? call.args[0] : undefined;
    if (key) {
      const value = mergeTaint(env.get(container) ? this.fieldOf(env.get(container)!, extractConstString(key) ?? '', true) : null, plain[1]?.value ?? null);
      if (value) this.assignTarget({ _type: 'Subscript', value: owner, slice: key } as unknown as PyAstNode, value, mod, env, line);
      return value;
    }
    const spread = passed.find((p) => p.key === '**')?.value ?? null;
    const named = shortName === 'update' ? keyed(new Map(passed.filter((p) => p.key && p.key !== '**').map((p) => [p.key!, p.value]))) : null;
    const added = valueOf(plain[plain.length - 1]?.value ?? null) ?? mergeTaint(spread, named);
    if (!added) return undefined;
    // `self.__dict__.update(data)` sets attributes.
    const object = container.endsWith('.__dict__') ? container.slice(0, -'.__dict__'.length) : null;
    const before = env.get(object ?? container) ?? null;
    const known = before?.fields && added.fields ? new Map([...before.fields, ...added.fields]) : undefined;
    const after = mergeTaint(before, added)!;
    env.set(object ?? container, { ...after, fields: known ?? after.fields, bare: object && added.fields ? true : after.bare });
    return undefined;
  }

  /** `for key, value in d.items()`: the value stands for one of the keys that are known. */
  private rememberEntries(loop: PyFor, env: Env): void {
    const func = loop.iter._type === 'Call' ? (loop.iter as PyCall).func : undefined;
    const owner = func?._type === 'Attribute' && (func as { attr?: string }).attr === 'items' ? getDottedName((func as unknown as { value: PyAstNode }).value) : null;
    const value = getDottedName((loop.target as PyListOrTuple).elts?.[1]);
    const entries = owner ? env.get(owner)?.fields : undefined;
    if (value && entries && env.has(value)) env.set(value, { ...env.get(value)!, entries });
  }

  /** `getattr(o, "name", default)` and `setattr(self, key, value)`. */
  private attributeByName(call: PyCall, passed: Passed[], mod: PyModuleInfo, fn: PyFunctionSymbol, env: Env, ctx: FlowContext): State {
    const [owner, name] = call.args;
    const attr = extractConstString(name);
    const node = { _type: 'Attribute', value: owner, attr, lineno: call.lineno } as unknown as PyAstNode;
    const value = passed[2]?.value ?? null;
    if (getDottedName(call.func) === 'getattr') return mergeTaint(attr ? this.evalRaw(node, mod, fn, env, ctx) : valueOf(passed[0].value), value);
    const target = getDottedName(owner);
    const entries = env.get(getDottedName(call.args[2]) || '')?.entries;
    if (attr) this.assignTarget(node, value, mod, env, call.lineno || fn.line);
    else if (value && entries) for (const [key, held] of entries) this.assignTarget({ ...node, attr: key } as unknown as PyAstNode, held, mod, env, call.lineno || fn.line);
    // Any attribute may have been set.
    else if (target && value) env.set(target, { ...cloneTaint(flat(value)!), objectClass: this.classOfLocal(target, mod, fn) });
    return null;
  }

  /** `jwt.decode(token, options={"verify_signature": False})`: what comes back is what the caller wrote. */
  private decodesUnverified(call: PyCall, resolvedDotted: string, mod: PyModuleInfo): boolean {
    if (!/(?:^|\.)jwt\.decode$/.test(resolvedDotted)) return false;
    if (extractConstBool(getKeywordArg(call, 'verify')) === false) return true;
    const given = getKeywordArg(call, 'options');
    const options = given?._type === 'Name' ? mod.topLevelAssigns.get((given as PyName).id)?.value : given;
    return options?._type === 'Dict' && (options as PyDict).keys.some((k, i) => extractConstString(k) === 'verify_signature' && extractConstBool((options as PyDict).values[i]) === false);
  }

  /** `Job(host)`: the constructor runs, and the object holds what it stored. */
  private construct(cls: PyClassSymbol, passed: Passed[], mod: PyModuleInfo, fn: PyFunctionSymbol, env: Env, ctx: FlowContext, line: number): State {
    let built = passed.reduce<State>((acc, p) => mergeTaint(acc, valueOf(p.value)), null);
    // Flask-WTF forms fill themselves from the request.
    if (inherits(this.graph, cls, /^(?:\w+\.)?FlaskForm$/)) built = mergeTaint(built, makeSourceTaint(`HTTP form \`${cls.name}\``, mod.file, line, mod.parsed.lines));
    const init = this.findMethod(cls, '__init__');
    if (!init) {
      const named = passed.filter((p) => p.key && p.key !== '**');
      const cleanFields = new Set(named.filter((p) => !p.value).map((p) => p.key!));
      const fields = new Map(named.filter((p) => p.value).map((p) => [p.key!, p.value]));
      // Each value is a column of its own: an id the database gives is none of them.
      if (fields.size && named.length === passed.length && named.every((p) => cls.classAttributes.has(p.key!))) return { ...keyed(new Map(named.map((p) => [p.key!, p.value])))!, bare: true, objectClass: cls };
      if (!built) return fields.size ? { ...keyed(fields)!, bare: true, objectClass: cls } : null;
      return { ...cloneTaint(built), positions: undefined, objectClass: cls, fields: fields.size ? fields : undefined, cleanFields: passed.some((p) => !p.key) || !cleanFields.size ? undefined : cleanFields };
    }
    if (!passed.some((p) => p.value) && !this.readsInput(init)) return built && { ...cloneTaint(built), objectClass: cls };
    const own: Env = new Map();
    this.invoke(init, passed, null, 'self', false, mod, fn, line, own, ctx);
    const params: Env = new Map();
    this.bindArguments(init, passed, params, mod, fn, line, ctx);
    return this.builtObject(built, cls, init, own, params);
  }

  /** What was passed in may sit in any attribute, except in those the constructor visibly fills with something else. */
  private builtObject(built: State, cls: PyClassSymbol, init: PyFunctionSymbol, env: Env, params: Env): State {
    const self = this.objectState('self', env, cls);
    if (!built || (self && !self.bare)) return self && { ...self, objectClass: cls };
    const cleanFields = new Set<string>(cls.classAttributes.keys());
    walkPyAst(init.node, (n) => {
      if (n._type !== 'Assign') return;
      let fixed = true;
      walkPyAst((n as PyAssign).value, (v) => {
        const free = v._type === 'Name' && (v as PyName).id !== 'self' && init.params.includes((v as PyName).id) && !params.has((v as PyName).id);
        if (v._type === 'Call' || (v._type === 'Name' && !free)) fixed = false;
      });
      for (const target of (n as PyAssign).targets) {
        const name = /^self\.(\w+)$/.exec(getDottedName(target) || '')?.[1];
        if (name && fixed) cleanFields.add(name);
        else if (name) cleanFields.delete(name);
      }
    });
    return { ...cloneTaint(built), positions: undefined, objectClass: cls, fields: self?.fields, cleanFields };
  }

  /** `response.headers["Location"] = tainted` is a redirect even without a redirect helper. */
  private checkLocationHeader(
    a: PyAssign,
    taint: PyTaintState,
    mod: PyModuleInfo,
    fn: PyFunctionSymbol,
    fw: PythonFrameworkKind,
  ): void {
    const target = a.targets?.[0];
    if (target?._type !== 'Subscript') return;
    if (!/^location$/i.test(extractConstString((target as PySubscript).slice) || '')) return;
    if (isGuardedRedirect(taint)) return;
    this.emitSink('PY-OPEN-REDIRECT', 'open-redirect', 'Open Redirect', 'CWE-601', 'Medium',
      'Location header', taint, mod, a.lineno || fn.line, fw,
      'Redirect only to relative paths or an explicit host allowlist.');
  }

  private emitSink(
    ruleId: string,
    vulnFamily: string,
    category: string,
    cweId: string,
    severity: Severity,
    sinkLabel: string,
    taint: PyTaintState,
    mod: PyModuleInfo,
    line: number,
    framework: PythonFrameworkKind,
    remediation: string,
  ): void {
    const definite = taint.certainty === 'definite';
    this.emitFinding({
      ruleId,
      vulnFamily,
      sinkKey: `${sinkLabel}@${line}`,
      title: `${category} via ${sinkLabel}`,
      description: `Untrusted input from ${taint.sourceLabel} reaches ${sinkLabel} without neutralization.`,
      vulnerabilityCategory: category,
      cweId,
      owaspCategory: 'A03:2021 - Injection',
      severity,
      confidence: definite ? 'High' : 'Medium',
      verificationStatus: definite ? 'Confirmed' : 'Strong Evidence',
      verificationRationale: `Python AST taint analysis traced ${taint.sourceLabel} into ${sinkLabel} at ${mod.file}:${line}.`,
      file: mod.file,
      line,
      taint,
      sinkLabel,
      framework,
      remediation,
      remediationAfter: remediation,
    });
  }

  /** Sinks of `http.server` handlers and of XPath, LDAP, header, format-string and regex APIs. */
  private checkProtocolSinks(
    call: PyCall,
    rawDotted: string,
    resolvedDotted: string,
    shortName: string,
    argTaints: (PyTaintState | null)[],
    kwTaints: Map<string, PyTaintState | null>,
    receiverTaint: PyTaintState | null,
    mod: PyModuleInfo,
    fn: PyFunctionSymbol,
    fw: PythonFrameworkKind,
    firstText: string,
  ): void {
    const line = call.lineno || fn.line;
    const sink = (
      ruleId: string,
      family: string,
      category: string,
      cwe: string,
      severity: Severity,
      taint: PyTaintState,
      fix: string,
    ) => {
      if (taint.sanitizers.has('int_cast') || taint.sanitizers.has('strict_allowlist')) {
        this.findingsSuppressedBySanitizer++;
        return;
      }
      this.emitSink(ruleId, family, category, cwe, severity, `${rawDotted || shortName}()`, taint, mod, line, fw, fix);
    };

    // Tornado's `self.write(str)` is sent as HTML.
    const tornadoWrite = rawDotted === 'self.write' && isRequestHandlerClass(mod, fn.className) && Array.from(mod.imports.values()).some((i) => /^tornado/.test(i.rawModule));
    if ((rawDotted === 'self.wfile.write' || tornadoWrite) && argTaints[0] && isRequestHandlerClass(mod, fn.className)) {
      const t = argTaints[0];
      if (t.sanitizers.has('html_escape') || t.sanitizers.has('strict_allowlist') || t.sanitizers.has('int_cast')) this.findingsSuppressedBySanitizer++;
      else if (t.hasHtml || this.nodeContainsHtmlLiteral(call) || this.servesHtml(fn)) {
        sink('PY-XSS', 'xss', 'Cross-Site Scripting (XSS)', 'CWE-79', 'High', t, 'Escape values with html.escape() before writing them into HTML.');
      }
    }
    if (shortName === 'send_header' && argTaints[1]) {
      if (/^location$/i.test(extractConstString(call.args[0]) || '')) {
        if (!isGuardedRedirect(argTaints[1])) {
          sink('PY-OPEN-REDIRECT', 'open-redirect', 'Open Redirect', 'CWE-601', 'Medium', argTaints[1], 'Redirect only to relative paths or an explicit host allowlist.');
        }
      } else {
        sink('PY-HEADER-INJECTION', 'header-injection', 'HTTP Header Injection', 'CWE-113', 'Medium', argTaints[1], 'Strip CR and LF from header values, or allowlist them.');
      }
    }
    if (/^HTTP(?:Found|MovedPermanently|SeeOther|TemporaryRedirect|PermanentRedirect)$/.test(shortName) && argTaints[0]) {
      if (!isGuardedRedirect(argTaints[0])) {
        sink('PY-OPEN-REDIRECT', 'open-redirect', 'Open Redirect', 'CWE-601', 'Medium', argTaints[0], 'Redirect only to relative paths or an explicit host allowlist.');
      }
    }
    if (shortName === 'xpath' && argTaints[0]) {
      sink('PY-XPATH-INJECTION', 'xpath-injection', 'XPath Injection', 'CWE-643', 'High', argTaints[0], 'Pass values as XPath variables: tree.xpath("//u[name=$n]", n=value).');
    }
    if (
      /^(?:search|search_s|search_ext|search_ext_s)$/.test(shortName) &&
      Array.from(mod.imports.values()).some((i) => /^ldap/.test(i.rawModule))
    ) {
      // ldap3 takes the filter second, python-ldap third.
      const filter = Array.from(mod.imports.values()).some((i) => /^ldap3/.test(i.rawModule))
        ? argTaints[1] || kwTaints.get('search_filter')
        : argTaints[2] || kwTaints.get('filterstr');
      if (filter) sink('PY-LDAP-INJECTION', 'ldap-injection', 'LDAP Injection', 'CWE-90', 'High', filter, 'Escape filter values with ldap.filter.escape_filter_chars().');
    }
    // A client-chosen glob pattern lists whatever it names.
    if (/^glob\.(?:glob|iglob)$/.test(resolvedDotted) && argTaints[0] &&
        !(['path_confined', 'path_basename', 'strict_allowlist', 'int_cast'] as PySanitizerTag[]).some((tag) => argTaints[0]!.sanitizers.has(tag))) {
      sink('PY-PATH-TRAVERSAL', 'path-traversal', 'Path Traversal', 'CWE-22', 'High', argTaints[0], 'Escape the value with glob.escape() and confine it to one directory.');
    }
    // ElementTree paths support predicates, so a value spliced into `[@name='...']` rewrites the query.
    if (/^(?:findall|find|iterfind|findtext)$/.test(shortName) && argTaints[0] && call.args[0] &&
        this.nodeContainsText(call.args[0], /\[@?[\w.-]*\s*=?\s*['"]?/) &&
        Array.from(mod.imports.values()).some((i) => /^(?:xml|lxml|defusedxml)/.test(i.rawModule))) {
      sink('PY-XPATH-INJECTION', 'xpath-injection', 'XPath Injection', 'CWE-643', 'High', argTaints[0], 'Compare attribute values in Python instead of splicing them into the path.');
    }
    if ((resolvedDotted === 'importlib.import_module' || rawDotted === '__import__') && argTaints[0]) {
      sink('PY-CODE-EXEC', 'code-execution', 'Dynamic Module Import', 'CWE-94', 'High', argTaints[0], 'Map the input to a fixed set of module names.');
    }
    // `params["fmt"].format(obj=obj)`: the attacker writes the format string and can read object attributes.
    if ((shortName === 'format' || shortName === 'format_map') && receiverTaint && call.func._type === 'Attribute') {
      const receiver = (call.func as { value: PyAstNode }).value;
      const direct =
        receiver._type === 'Subscript' ||
        (receiver._type === 'Call' && /\.get$/.test(getDottedName((receiver as PyCall).func) || ''));
      if (direct && (call.args.length > 0 || call.keywords.length > 0)) {
        sink('PY-FORMAT-STRING', 'format-string', 'Format String Injection', 'CWE-134', 'Medium', receiverTaint, 'Keep the format string constant and pass untrusted data only as arguments.');
      }
    }
    // `([class]*[class])*`: a repeated group with no separator backtracks exponentially.
    if (/^re\.(?:compile|search|match|fullmatch|findall|finditer)$/.test(resolvedDotted) && argTaints[1] &&
        /\((?:\?:)?(?:\[(?:\\.|[^\]\\])*\]|\\[wds]|[A-Za-z0-9])[*+](?:(?:\[(?:\\.|[^\]\\])*\]|\\[wds])[?*]|\[(?:\\.|[^\]\\])*\]|\\[wd])?\)[*+]/.test(firstText || this.localConst(call.args[0], fn))) {
      sink('PY-REDOS', 'redos', 'Regular Expression Denial of Service', 'CWE-1333', 'Medium', argTaints[1], 'Remove the nested repetition, or bound the input length.');
    }
    if (resolvedDotted === 'json.loads' && argTaints[0] && /cookies/i.test(argTaints[0].sourceLabel) &&
        argTaints[0].steps.some((s) => /b(?:ase)?64|b64decode/.test(s.label)) && !argTaints[0].sanitizers.has('authenticated') && !this.checksMac(fn)) {
      sink('PY-UNSIGNED-COOKIE', 'unsigned-cookie', 'Unsigned Client-Side Session', 'CWE-565', 'High', argTaints[0], 'Sign the cookie (itsdangerous, Flask session) and verify it before use.');
    }
    if (/^re\.(?:compile|search|match|fullmatch|findall|finditer|sub|split)$/.test(resolvedDotted) && argTaints[0]) {
      // `re.compile(value)` on its own only asks whether the pattern is valid.
      if (!/^\s*\w+\.compile\(.*\)\s*$/.test(mod.parsed.lines[line - 1] || '')) sink('PY-REDOS', 'redos', 'Regular Expression Denial of Service', 'CWE-1333', 'Medium', argTaints[0], 'Pass untrusted text through re.escape() before building a pattern.');
    }
  }

  private servesHtml(fn: PyFunctionSymbol): boolean {
    let html = false;
    walkPyAst(fn.node, (n) => {
      if (extractConstString(n)?.toLowerCase().includes('text/html')) html = true;
      return !html;
    });
    return html;
  }

  // ── Rules A–K Sink Evaluation ─────────────────────────────────────────────

  private checkAllSinks(
    call: PyCall,
    rawDotted: string,
    resolvedDotted: string,
    shortName: string,
    argTaints: (PyTaintState | null)[],
    kwTaints: Map<string, PyTaintState | null>,
    receiverTaint: PyTaintState | null,
    mod: PyModuleInfo,
    fn: PyFunctionSymbol,
    ctx: { framework: PythonFrameworkKind },
    env: Map<string, PyTaintState>,
  ): void {
    const line = call.lineno || fn.line;
    const fw = ctx.framework;

    // ── Rule A: Command Injection (`PY-CMD-INJECTION`) ──────────────────────
    const isOsShell =
      /^(?:os\.(?:system|popen)|(?:subprocess|commands)\.(?:getoutput|getstatusoutput)|asyncio\.create_subprocess_shell)$/.test(
        resolvedDotted,
      );
    const isSubprocess =
      resolvedDotted === 'subprocess.run' ||
      resolvedDotted === 'subprocess.Popen' ||
      resolvedDotted === 'subprocess.call' ||
      resolvedDotted === 'subprocess.check_output' ||
      resolvedDotted === 'subprocess.check_call';

    if (isOsShell || isSubprocess) {
      const cmdNode = call.args[0] || getKeywordArg(call, 'args');
      const cmdTaint = argTaints[0] || kwTaints.get('args') || null;
      if (cmdTaint) {
        this.checkCommandFetch(cmdNode ?? undefined, cmdTaint, `${resolvedDotted}()`, mod, line, fw);
        if (cmdTaint.sanitizers.has('int_cast') || cmdTaint.sanitizers.has('strict_allowlist')) {
          this.findingsSuppressedBySanitizer++;
          return;
        }
        const shellKw = getKeywordArg(call, 'shell');
        const shellTrue = isOsShell || extractConstBool(shellKw) === true;

        // Whoever answers the prompt of a terminal program can start programs already.
        if (isSubprocess && !shellTrue && cmdTaint.certainty === 'potential' && cmdTaint.sourceLabel.includes('stdin `input()`')) {
          this.findingsSuppressedBySanitizer++;
          return;
        }

        // Inspect if `subprocess.*` passes an explicit list with fixed non-shell binary and shell=False/omitted
        if (isSubprocess && !shellTrue && cmdNode) {
          // `cmd = ["ffprobe", path]` and then `run(cmd)` is the same call.
          let argv = cmdNode;
          if (cmdNode._type === 'Name') this.assignedValue(fn, (cmdNode as PyName).id, (n) => n?._type === 'List' && extractConstString((n as PyListOrTuple).elts[0]) !== null && !!(argv = n));
          if (argv._type === 'List' || argv._type === 'Tuple') {
            const elts = (argv as PyListOrTuple).elts || [];
            const binLit = extractConstString(elts[0]);
            const isShellWrapper =
              binLit !== null &&
              /^(?:\/bin\/|\/usr\/bin\/)?(?:sh|bash|zsh|dash|ksh|cmd|cmd\.exe|powershell|pwsh)$/i.test(binLit) &&
              elts.some((e) => {
                const s = extractConstString(e);
                return s === '-c' || s === '/c' || s === '-Command';
              });
            if (binLit && !isShellWrapper) {
              // Safe parameterized argument array with shell=False and fixed non-shell executable!
              this.findingsSuppressedBySanitizer++;
              return;
            }
          }
        }

        // `shlex.quote` neutralizes shell metacharacters in quoted contexts; treat as sanitized
        if (cmdTaint.sanitizers.has('shell_quote')) {
          this.findingsSuppressedBySanitizer++;
          return;
        }

        const isDefinite = cmdTaint.certainty === 'definite';
        this.emitFinding({
          ruleId: 'PY-CMD-INJECTION',
          vulnFamily: 'command-injection',
          sinkKey: `${resolvedDotted}@${line}`,
          title: `OS Command Injection via ${resolvedDotted}()`,
          description: `Attacker-controlled input from ${cmdTaint.sourceLabel} reaches ${resolvedDotted}()${shellTrue ? ' with shell execution enabled' : ' without fixed-binary argument isolation'}, enabling arbitrary OS command execution.`,
          vulnerabilityCategory: 'Command Injection',
          cweId: 'CWE-78',
          owaspCategory: 'A03:2021 - Injection',
          severity: shellTrue ? 'Critical' : 'High',
          confidence: isDefinite ? 'High' : 'Medium',
          verificationStatus: isDefinite ? 'Confirmed' : 'Strong Evidence',
          verificationRationale: `Python AST taint analysis traced ${cmdTaint.sourceLabel} to ${resolvedDotted}() at ${mod.file}:${line}${shellTrue ? ' (shell invocation)' : ''}.`,
          file: mod.file,
          line,
          taint: cmdTaint,
          sinkLabel: `${resolvedDotted}()`,
          framework: fw,
          remediation:
            'Use `subprocess.run(["fixed-binary", arg], shell=False, check=True)` with a constant executable name and separate argument list, and enforce a strict allowlist on untrusted inputs.',
          remediationAfter: `subprocess.run(["ping", "-c", "1", validated_host], shell=False, check=True)`,
        });
      }
      return;
    }

    // ── Rule B: SQL Injection (`PY-SQL-INJECTION`) ──────────────────────────
    const isSqlExec =
      shortName === 'execute' ||
      shortName === 'executemany' ||
      shortName === 'raw' ||
      shortName === 'extra' ||
      resolvedDotted === 'sqlalchemy.text' ||
      resolvedDotted === 'django.db.models.expressions.RawSQL' ||
      shortName === 'RawSQL';

    if (isSqlExec) {
      const qNode = call.args[0] || getKeywordArg(call, 'sql') || getKeywordArg(call, 'raw_query');
      const qTaint = argTaints[0] || kwTaints.get('sql') || kwTaints.get('raw_query') || null;
      // Django `.extra(where=..., select=..., tables=..., order_by=...)`
      const extraTaint =
        shortName === 'extra'
          ? kwTaints.get('where') ||
            kwTaints.get('select') ||
            kwTaints.get('tables') ||
            kwTaints.get('order_by') ||
            null
          : null;
      const activeTaint = qTaint || extraTaint;

      // Safe parameterized query: first arg is a constant string literal or known untainted constant variable
      const isConstQuery =
        qNode !== undefined &&
        !qTaint &&
        !extraTaint &&
        (extractConstString(qNode) !== null ||
          (qNode._type === 'Name' && !activeTaint));
      if (isConstQuery) {
        if (argTaints.slice(1).some(Boolean)) this.findingsSuppressedBySanitizer++;
        return;
      }

      if (activeTaint) {
        if (activeTaint.sanitizers.has('int_cast') || activeTaint.sanitizers.has('strict_allowlist')) {
          // One cleaned value says nothing about the others formatted into the same text.
          if (this.everyInterpolationClean(call.args[0], fn, env)) this.clearedSql.add(`${mod.file}::${line}`);
          this.findingsSuppressedBySanitizer++;
          return;
        }
        // Verify this looks like a SQL sink (avoid false positives on generic `task.execute()` methods)
        const snippet = getPySnippet(mod.parsed.lines, line);
        const queryHasSql =
          resolvedDotted === 'sqlalchemy.text' ||
          shortName === 'RawSQL' ||
          shortName === 'raw' ||
          shortName === 'extra' ||
          activeTaint.hasSqlKeyword === true ||
          /(?:cursor|cur|conn|db|session|engine|connection|connections)\.(?:execute|executemany)/i.test(rawDotted) ||
          isSqlStringLiteral(snippet) ||
          (qNode ? this.nodeContainsSqlLiteral(qNode) : false) ||
          activeTaint.steps.some((s) => isSqlStringLiteral(s.snippet));

        if (!queryHasSql) return;

        this.emitFinding({
          ruleId: 'PY-SQL-INJECTION',
          vulnFamily: 'sql-injection',
          sinkKey: `${rawDotted}@${line}`,
          title: `SQL Injection via dynamic query in ${rawDotted}()`,
          description: `Untrusted input from ${activeTaint.sourceLabel} is dynamically interpolated into a SQL statement passed to ${rawDotted}() instead of using bound query parameters.`,
          vulnerabilityCategory: 'SQL Injection',
          cweId: 'CWE-89',
          owaspCategory: 'A03:2021 - Injection',
          severity: 'Critical',
          confidence: activeTaint.certainty === 'definite' ? 'High' : 'Medium',
          verificationStatus: activeTaint.certainty === 'definite' ? 'Confirmed' : 'Strong Evidence',
          verificationRationale: `Python AST taint analysis traced untrusted input from ${activeTaint.sourceLabel} into a dynamically constructed SQL query at ${mod.file}:${line}.`,
          file: mod.file,
          line,
          taint: activeTaint,
          sinkLabel: `${rawDotted}()`,
          framework: fw,
          remediation:
            'Use parameterized queries (e.g., `cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))` or SQLAlchemy `text("... :id").bindparams(id=user_id)`) or ORM `.filter()` methods.',
          remediationAfter: `cursor.execute("SELECT * FROM users WHERE username = %s", (username,))`,
        });
      }
      return;
    }

    // ── Rule C: NoSQL Injection (`PY-NOSQL-INJECTION`) ──────────────────────
    const isMongoSink =
      shortName === 'find' ||
      shortName === 'find_one' ||
      shortName === 'update_one' ||
      shortName === 'update_many' ||
      shortName === 'delete_one' ||
      shortName === 'delete_many' ||
      shortName === 'aggregate' ||
      shortName === 'count_documents';

    if (isMongoSink && argTaints[0]) {
      const hasMongoContext =
        Array.from(mod.imports.values()).some((i) =>
          /^(?:pymongo|motor|mongoengine|beanie|bson|montydb|mongomock|flask_pymongo)/.test(i.rawModule),
        ) || /(?:collection|coll|mongo|db\.\w+|users_col|orders_col|invoices_col)\./i.test(rawDotted);

      if (hasMongoContext) {
        const filterTaint = argTaints[0];
        if (
          filterTaint.sanitizers.has('int_cast') ||
          // A scalar cannot smuggle in an operator object, but `$where` text is run as JavaScript.
          (filterTaint.sanitizers.has('scalar_coerced') && !this.nodeContainsText(call.args[0], /^\$where$/)) ||
          filterTaint.sanitizers.has('strict_allowlist')
        ) {
          this.findingsSuppressedBySanitizer++;
          return;
        }
        // Only flag when raw untrusted dict/JSON object or `$where` operator reaches Mongo query!
        const filterNode = call.args[0];
        const hasDollarWhere =
          filterNode?._type === 'Dict' &&
          (filterNode as PyDict).keys.some((k) => extractConstString(k) === '$where');
        const passesRawUntrustedObj = filterTaint.isStructuredDict || hasDollarWhere;

        if (passesRawUntrustedObj) {
          this.emitFinding({
            ruleId: 'PY-NOSQL-INJECTION',
            vulnFamily: 'nosql-injection',
            sinkKey: `${rawDotted}@${line}`,
            title: `NoSQL Operator Injection in MongoDB ${shortName}()`,
            description: `Unvalidated structured request payload from ${filterTaint.sourceLabel} is passed into MongoDB \`${rawDotted}()\`, allowing attacker-supplied query operators (such as \`$ne\`, \`$gt\`, or \`$where\`).`,
            vulnerabilityCategory: 'NoSQL Injection',
            cweId: 'CWE-943',
            owaspCategory: 'A03:2021 - Injection',
            severity: 'High',
            confidence: filterTaint.certainty === 'definite' ? 'High' : 'Medium',
            verificationStatus: filterTaint.certainty === 'definite' ? 'Confirmed' : 'Strong Evidence',
            verificationRationale: `Python AST taint analysis traced an uncoerced JSON/dict payload from ${filterTaint.sourceLabel} directly into MongoDB query ${rawDotted}() at ${mod.file}:${line}.`,
            file: mod.file,
            line,
            taint: filterTaint,
            sinkLabel: `${rawDotted}()`,
            framework: fw,
            remediation:
              'Explicitly extract and coerce expected scalar fields (e.g., `{"username": str(username)}`) or validate payloads with a strict Pydantic schema; never pass raw JSON dicts or `$where` expressions to MongoDB.',
            remediationAfter: `users_col.find_one({"username": str(username), "active": True})`,
          });
        }
      }
      return;
    }

    // ── Rule D: SSRF (`PY-SSRF`) ────────────────────────────────────────────
    const isHttpClientSink =
      /^requests\.(?:get|post|put|patch|delete|head|options|request)$/.test(resolvedDotted) ||
      /^httpx\.(?:get|post|put|patch|delete|head|options|request)$/.test(resolvedDotted) ||
      /^urllib\.request\.urlopen$/.test(resolvedDotted) ||
      shortName === 'urlopen' ||
      (/^(?:session|sess|s|client|http|http_client|async_client)\.(?:get|post|put|patch|delete|request)$/.test(rawDotted) &&
        // A module of the project with such a name is followed into, not guessed at.
        !resolvePythonCallable(this.graph, mod.file, rawDotted, fn.className).fn &&
        !this.checksAddresses(rawDotted.split('.')[0], mod, fn) &&
        // `client.put(Entity(...))` stores an object, a URL is text.
        !this.assignedValue(fn, getDottedName(call.args[0]) || '', (n) => n?._type === 'Call' && /(?:^|\.)(?!\w*(?:URL|Url|Path))[A-Z]\w*$/.test(getDottedName((n as PyCall).func) || '')) &&
        Array.from(mod.imports.values()).some((i) => /^(?:requests|httpx|aiohttp|urllib)/.test(i.rawModule)));

    if (isHttpClientSink) {
      // `.request(method, url)` takes the URL second.
      const urlTaint = argTaints[shortName === 'request' ? 1 : 0] || kwTaints.get('url') || null;
      if (urlTaint) {
        if (
          urlTaint.sanitizers.has('url_allowlist') ||
          urlTaint.sanitizers.has('strict_allowlist') ||
          urlTaint.sanitizers.has('int_cast') ||
          urlTaint.isFixedHostUrl
        ) {
          this.findingsSuppressedBySanitizer++;
          return;
        }
        this.emitFinding({
          ruleId: 'PY-SSRF',
          vulnFamily: 'ssrf',
          sinkKey: `${resolvedDotted || rawDotted}@${line}`,
          title: `Server-Side Request Forgery (SSRF) via ${rawDotted}()`,
          description: `Attacker-controlled URL input from ${urlTaint.sourceLabel} reaches outbound HTTP client \`${rawDotted}()\` without host allowlisting or private-IP egress validation.`,
          vulnerabilityCategory: 'Server-Side Request Forgery (SSRF)',
          cweId: 'CWE-918',
          owaspCategory: 'A10:2021 - Server-Side Request Forgery',
          severity: 'High',
          confidence: urlTaint.certainty === 'definite' ? 'High' : 'Medium',
          verificationStatus: urlTaint.certainty === 'definite' ? 'Confirmed' : 'Strong Evidence',
          verificationRationale: `Python AST taint analysis traced ${urlTaint.sourceLabel} to outbound HTTP request ${rawDotted}() at ${mod.file}:${line} with no verified host allowlist.`,
          file: mod.file,
          line,
          taint: urlTaint,
          sinkLabel: `${rawDotted}()`,
          framework: fw,
          remediation:
            'Parse the target URL with `urllib.parse.urlparse()`, verify scheme is `https`, enforce an explicit host allowlist, and block loopback/link-local/RFC1918 IP ranges after DNS resolution.',
          remediationAfter: `parsed = urlparse(url)\nif parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:\n    raise ValueError("Blocked host")\nrequests.get(url, timeout=5, allow_redirects=False)`,
        });
      }
      return;
    }

    // ── Rule E & K: Path Traversal (`PY-PATH-TRAVERSAL`) & File Upload (`PY-FILE-UPLOAD`)
    const isSafeSendFromDir = resolvedDotted === 'flask.send_from_directory' || shortName === 'send_from_directory';
    if (isSafeSendFromDir) {
      // Flask's send_from_directory(FIXED_DIR, filename) safely confines filename unless directory arg itself is tainted
      if (!argTaints[0] && argTaints[1]) {
        this.findingsSuppressedBySanitizer++;
        return;
      }
    }

    const isFileSaveSink = shortName === 'save' && receiverTaint?.isUploadFilename;
    const isFileOpenSink =
      this.isBuiltinOpen(rawDotted, mod) ||
      resolvedDotted === 'io.open' ||
      resolvedDotted === 'flask.send_file' ||
      shortName === 'send_file' ||
      resolvedDotted === 'fastapi.responses.FileResponse' ||
      resolvedDotted === 'starlette.responses.FileResponse' ||
      resolvedDotted === 'django.http.FileResponse' ||
      shortName === 'FileResponse' ||
      shortName === 'read_text' ||
      shortName === 'read_bytes' ||
      shortName === 'write_text' ||
      shortName === 'write_bytes' ||
      resolvedDotted === 'shutil.copy' ||
      resolvedDotted === 'shutil.move' ||
      resolvedDotted === 'os.remove' ||
      resolvedDotted === 'os.unlink' ||
      resolvedDotted === 'shutil.rmtree' ||
      /^os\.(?:listdir|scandir|walk)$/.test(resolvedDotted);
    // `path.open()` on a path object built from input.
    const mode = extractConstString(call.args[0]);
    const isPathOpen = shortName === 'open' && rawDotted !== 'open' && !!receiverTaint && (call.args.length === 0 || /^[rwax]b?\+?$/.test(mode || ''));

    // `send_file(BytesIO(data))` sends bytes, not a file somebody named.
    if (isFileOpenSink && /(?:^|\.)(?:BytesIO|StringIO)$/.test(getDottedName((call.args[0] as PyCall | undefined)?.func) || '')) return;

    if (isFileSaveSink || isFileOpenSink || isPathOpen) {
      const pathTaint =
        isPathOpen || shortName === 'read_text' || shortName === 'read_bytes' || shortName === 'write_text' || shortName === 'write_bytes'
          ? receiverTaint
          : argTaints[0] || kwTaints.get('path') || kwTaints.get('path_or_file') || null;

      if (pathTaint) {
        if (
          pathTaint.sanitizers.has('path_confined') ||
          pathTaint.sanitizers.has('path_basename') ||
          pathTaint.sanitizers.has('safe_filename') ||
          pathTaint.sanitizers.has('int_cast') ||
          pathTaint.sanitizers.has('strict_allowlist')
        ) {
          this.findingsSuppressedBySanitizer++;
          return;
        }

        if (isFileSaveSink || pathTaint.isUploadFilename) {
          this.emitFinding({
            ruleId: 'PY-FILE-UPLOAD',
            vulnFamily: 'file-upload',
            sinkKey: `upload:${rawDotted}@${line}`,
            title: `Insecure File Upload Path via unsanitized upload filename in ${rawDotted}()`,
            description: `Uploaded filename from ${pathTaint.sourceLabel} is used in a filesystem write/save operation without \`secure_filename()\`, \`os.path.basename()\`, or base-directory confinement, risking path traversal and arbitrary file overwrite.`,
            vulnerabilityCategory: 'Unrestricted File Upload / Path Traversal',
            // Any file type may be uploaded elsewhere; what is wrong here is where it lands.
            cweId: 'CWE-22',
            owaspCategory: 'A04:2021 - Insecure Design',
            severity: 'High',
            confidence: pathTaint.certainty === 'definite' ? 'High' : 'Medium',
            verificationStatus: pathTaint.certainty === 'definite' ? 'Confirmed' : 'Strong Evidence',
            verificationRationale: `Python AST taint analysis traced unsanitized upload filename ${pathTaint.sourceLabel} into ${rawDotted}() at ${mod.file}:${line}.`,
            file: mod.file,
            line,
            taint: pathTaint,
            sinkLabel: `${rawDotted}()`,
            framework: fw,
            remediation:
              'Sanitize uploaded filenames with `werkzeug.utils.secure_filename()` (or generate a UUID filename), enforce an explicit extension allowlist, and verify the resolved path remains inside the upload directory.',
            remediationAfter: `safe_name = secure_filename(uploaded.filename)\nassert Path(safe_name).suffix.lower() in {".png", ".jpg", ".pdf"}\ndest = (UPLOAD_DIR / safe_name).resolve()\nassert dest.is_relative_to(UPLOAD_DIR.resolve())`,
          });
        } else {
          // Reading files is what a file tool is for; which directories it may read is for its owner to say.
          const definite = pathTaint.certainty === 'definite' && !pathTaint.sourceLabel.startsWith('MCP tool');
          this.emitFinding({
            ruleId: 'PY-PATH-TRAVERSAL',
            vulnFamily: 'path-traversal',
            // One tool that reads, changes and writes the file it is told is one thing to fix.
            sinkKey: pathTaint.sourceLabel.startsWith('MCP tool') ? `${pathTaint.sourceLabel}@${pathTaint.sourceLine}` : `${rawDotted}@${line}`,
            title: `Path Traversal in filesystem sink ${rawDotted}()`,
            description: `Attacker-controlled path input from ${pathTaint.sourceLabel} reaches \`${rawDotted}()\` without canonical directory confinement (\`resolve()\` + \`is_relative_to()\`/\`startswith()\`) or \`os.path.basename()\`.`,
            vulnerabilityCategory: 'Path Traversal',
            cweId: 'CWE-22',
            owaspCategory: 'A01:2021 - Broken Access Control',
            severity: 'High',
            confidence: definite ? 'High' : 'Medium',
            verificationStatus: definite ? 'Confirmed' : 'Strong Evidence',
            verificationRationale: `Python AST taint analysis traced ${pathTaint.sourceLabel} to filesystem operation ${rawDotted}() at ${mod.file}:${line} without verified path confinement.`,
            file: mod.file,
            line,
            taint: pathTaint,
            sinkLabel: `${rawDotted}()`,
            framework: fw,
            remediation:
              'Canonicalize both base directory and target path with `Path.resolve()`, and verify `target.is_relative_to(base)` (or use Flask `send_from_directory(BASE_DIR, filename)`).',
            remediationAfter: `target = (BASE_DIR / filename).resolve()\nif not target.is_relative_to(BASE_DIR.resolve()):\n    abort(403)`,
          });
        }
      }
      return;
    }

    // ── Rule F: Unsafe Deserialization (`PY-UNSAFE-DESER`) ──────────────────
    const isPickle =
      resolvedDotted === 'pickle.loads' ||
      resolvedDotted === 'pickle.load' ||
      resolvedDotted === 'cPickle.loads' ||
      resolvedDotted === 'marshal.loads' ||
      resolvedDotted === 'dill.loads' ||
      resolvedDotted === 'jsonpickle.decode' ||
      resolvedDotted === 'pickle.Unpickler';

    const isYamlUnsafe =
      resolvedDotted === 'yaml.unsafe_load' ||
      resolvedDotted === 'yaml.load' ||
      resolvedDotted === 'yaml.load_all';

    if (isPickle) {
      const dataTaint = argTaints[0];
      if (dataTaint && !dataTaint.sanitizers.has('authenticated')) {
        this.emitFinding({
          ruleId: 'PY-UNSAFE-DESER',
          vulnFamily: 'unsafe-deserialization',
          sinkKey: `${resolvedDotted}@${line}`,
          title: `Unsafe Deserialization via ${resolvedDotted}()`,
          description: `Untrusted input from ${dataTaint.sourceLabel} is passed to \`${resolvedDotted}()\`, which executes arbitrary Python callables during unpickling and leads directly to Remote Code Execution.`,
          vulnerabilityCategory: 'Unsafe Deserialization',
          cweId: 'CWE-502',
          owaspCategory: 'A08:2021 - Software and Data Integrity Failures',
          severity: 'Critical',
          confidence: dataTaint.certainty === 'definite' ? 'High' : 'Medium',
          verificationStatus: dataTaint.certainty === 'definite' ? 'Confirmed' : 'Strong Evidence',
          verificationRationale: `Python AST taint analysis traced ${dataTaint.sourceLabel} into ${resolvedDotted}() at ${mod.file}:${line}.`,
          file: mod.file,
          line,
          taint: dataTaint,
          sinkLabel: `${resolvedDotted}()`,
          framework: fw,
          remediation:
            'Never deserialize untrusted data with `pickle`. Use JSON (`json.loads()`) with explicit schema validation (e.g., Pydantic).',
          remediationAfter: `payload = json.loads(raw_body)`,
        });
      }
      return;
    }

    if (isYamlUnsafe) {
      const loaderNode = getKeywordArg(call, 'Loader') || call.args[1];
      const loaderName = loaderNode ? getDottedName(loaderNode) || '' : '';
      const isSafeLoader = /(?:SafeLoader|CSafeLoader|BaseLoader|CBaseLoader)$/.test(loaderName);
      if (isSafeLoader) {
        this.findingsSuppressedBySanitizer++;
        return;
      }
      const dataTaint = argTaints[0]?.sanitizers.has('authenticated') ? null : argTaints[0];
      if (dataTaint) {
        this.emitFinding({
          ruleId: 'PY-UNSAFE-DESER',
          vulnFamily: 'unsafe-deserialization',
          sinkKey: `${resolvedDotted}@${line}`,
          title: `Unsafe YAML Deserialization via ${resolvedDotted}() without SafeLoader`,
          description: `Untrusted YAML from ${dataTaint.sourceLabel} is parsed with \`${resolvedDotted}()\` using an unsafe or omitted Loader, permitting arbitrary Python object instantiation and code execution.`,
          vulnerabilityCategory: 'Unsafe Deserialization',
          cweId: 'CWE-502',
          owaspCategory: 'A08:2021 - Software and Data Integrity Failures',
          severity: 'Critical',
          confidence: dataTaint.certainty === 'definite' ? 'High' : 'Medium',
          verificationStatus: dataTaint.certainty === 'definite' ? 'Confirmed' : 'Strong Evidence',
          verificationRationale: `Python AST taint analysis traced ${dataTaint.sourceLabel} into ${resolvedDotted}() without SafeLoader at ${mod.file}:${line}.`,
          file: mod.file,
          line,
          taint: dataTaint,
          sinkLabel: `${resolvedDotted}()`,
          framework: fw,
          remediation: 'Replace `yaml.load(...)` with `yaml.safe_load(...)` (or explicitly pass `Loader=yaml.SafeLoader`).',
          remediationAfter: `data = yaml.safe_load(raw_yaml)`,
        });
      }
      return;
    }

    // ── Rule G: Dynamic Code Execution (`PY-CODE-EXEC`) ─────────────────────
    if (rawDotted === 'eval' || rawDotted === 'exec' || rawDotted === 'compile') {
      const codeTaint = argTaints[0];
      if (codeTaint) {
        if (codeTaint.sanitizers.has('int_cast') || codeTaint.sanitizers.has('strict_allowlist') || onlyArithmetic(codeLines(mod.parsed), line, getDottedName(call.args[0]))) {
          this.findingsSuppressedBySanitizer++;
          return;
        }
        this.emitFinding({
          ruleId: 'PY-CODE-EXEC',
          vulnFamily: 'code-execution',
          sinkKey: `${rawDotted}@${line}`,
          title: `Dynamic Python Code Execution via ${rawDotted}()`,
          description: `Untrusted input from ${codeTaint.sourceLabel} reaches Python built-in \`${rawDotted}()\`, allowing arbitrary Python code execution on the server.`,
          vulnerabilityCategory: 'Dynamic Code Execution',
          cweId: 'CWE-94',
          owaspCategory: 'A03:2021 - Injection',
          severity: 'Critical',
          confidence: codeTaint.certainty === 'definite' ? 'High' : 'Medium',
          verificationStatus: codeTaint.certainty === 'definite' ? 'Confirmed' : 'Strong Evidence',
          verificationRationale: `Python AST taint analysis traced ${codeTaint.sourceLabel} directly into ${rawDotted}() at ${mod.file}:${line}.`,
          file: mod.file,
          line,
          taint: codeTaint,
          sinkLabel: `${rawDotted}()`,
          framework: fw,
          remediation:
            'Eliminate `eval()`/`exec()` on untrusted data. Use `ast.literal_eval()` for literal parsing or an explicit dictionary dispatch for operations.',
          remediationAfter: `value = ast.literal_eval(raw_expr)`,
        });
      }
      return;
    }

    // ── Rule H: Server-Side Template Injection (`PY-SSTI`) ──────────────────
    const isSstiSink =
      resolvedDotted === 'flask.render_template_string' ||
      shortName === 'render_template_string' ||
      resolvedDotted === 'jinja2.Template' ||
      resolvedDotted === 'mako.template.Template' ||
      resolvedDotted === 'django.template.Template' ||
      shortName === 'from_string';

    const jinjaEnv = shortName === 'from_string' && call.func._type === 'Attribute' ? (call.func as { value: PyAstNode }).value : null;
    const sandboxed = jinjaEnv?._type === 'Name' && /SandboxedEnvironment$/.test(this.localTypesOf(fn).get((jinjaEnv as PyName).id) || '');
    if (isSstiSink && !sandboxed) {
      const tmplTaint = argTaints[0] || kwTaints.get('source') || null;
      if (tmplTaint) {
        if (tmplTaint.sanitizers.has('strict_allowlist') || tmplTaint.sanitizers.has('int_cast')) {
          this.findingsSuppressedBySanitizer++;
          return;
        }
        this.emitFinding({
          ruleId: 'PY-SSTI',
          vulnFamily: 'ssti',
          sinkKey: `${rawDotted}@${line}`,
          title: `Server-Side Template Injection (SSTI) via ${rawDotted}()`,
          description: `Untrusted input from ${tmplTaint.sourceLabel} is compiled as template source code inside \`${rawDotted}()\`, allowing template expression injection and server-side code execution.`,
          vulnerabilityCategory: 'Server-Side Template Injection (SSTI)',
          cweId: 'CWE-1336',
          owaspCategory: 'A03:2021 - Injection',
          severity: 'Critical',
          confidence: tmplTaint.certainty === 'definite' ? 'High' : 'Medium',
          verificationStatus: tmplTaint.certainty === 'definite' ? 'Confirmed' : 'Strong Evidence',
          verificationRationale: `Python AST taint analysis traced ${tmplTaint.sourceLabel} into the template source argument of ${rawDotted}() at ${mod.file}:${line}.`,
          file: mod.file,
          line,
          taint: tmplTaint,
          sinkLabel: `${rawDotted}()`,
          framework: fw,
          remediation:
            'Render static template files with `render_template("view.html", user_val=val)` and pass untrusted data exclusively as context variables rather than concatenating it into template strings.',
          remediationAfter: `return render_template("greeting.html", name=user_name)`,
        });
      }
      return;
    }

    // ── Rule I: XSS (`PY-XSS`) ──────────────────────────────────────────────
    const isUnsafeHtmlMark =
      resolvedDotted === 'django.utils.safestring.mark_safe' ||
      resolvedDotted === 'django.utils.safestring.SafeString' ||
      resolvedDotted === 'django.utils.safestring.SafeText' ||
      shortName === 'mark_safe' ||
      shortName === 'SafeString' ||
      shortName === 'SafeText' ||
      resolvedDotted === 'markupsafe.Markup' ||
      resolvedDotted === 'flask.Markup' ||
      shortName === 'Markup';

    const isRawHtmlResponse =
      resolvedDotted === 'django.http.HttpResponse' ||
      resolvedDotted === 'aiohttp.web.Response' ||
      resolvedDotted === 'fastapi.responses.HTMLResponse' ||
      resolvedDotted === 'starlette.responses.HTMLResponse' ||
      shortName === 'HTMLResponse' ||
      shortName === 'HttpResponse' ||
      /^(?:flask|quart|werkzeug\.wrappers)\.(?:make_response|Response)$/.test(resolvedDotted) ||
      shortName === 'response_class' ||
      // Starlette and aiohttp-style responses name their type.
      (shortName === 'Response' && /text\/html/.test(extractConstString(getKeywordArg(call, 'media_type')) || ''));

    if (isUnsafeHtmlMark) {
      const htmlTaint = argTaints[0];
      if (htmlTaint) {
        if (htmlTaint.sanitizers.has('html_escape') || htmlTaint.sanitizers.has('int_cast') || htmlTaint.sanitizers.has('strict_allowlist')) {
          this.findingsSuppressedBySanitizer++;
          return;
        }
        this.emitFinding({
          ruleId: 'PY-XSS',
          vulnFamily: 'xss',
          sinkKey: `${rawDotted}@${line}`,
          title: `Cross-Site Scripting (XSS) via unescaped ${rawDotted}()`,
          description: `Untrusted input from ${htmlTaint.sourceLabel} is explicitly marked safe for raw HTML rendering via \`${rawDotted}()\` without HTML escaping or sanitization.`,
          vulnerabilityCategory: 'Cross-Site Scripting (XSS)',
          cweId: 'CWE-79',
          owaspCategory: 'A03:2021 - Injection',
          severity: 'High',
          confidence: htmlTaint.certainty === 'definite' ? 'High' : 'Medium',
          verificationStatus: htmlTaint.certainty === 'definite' ? 'Confirmed' : 'Strong Evidence',
          verificationRationale: `Python AST taint analysis traced unescaped input ${htmlTaint.sourceLabel} into ${rawDotted}() at ${mod.file}:${line}.`,
          file: mod.file,
          line,
          taint: htmlTaint,
          sinkLabel: `${rawDotted}()`,
          framework: fw,
          remediation:
            'Remove `mark_safe()`/`Markup()` on untrusted input, or construct HTML via `django.utils.html.format_html()` / `html.escape()` / `bleach.clean()`.',
          remediationAfter: `return format_html("<div>{}</div>", user_bio)`,
        });
      }
      return;
    }

    if (isRawHtmlResponse) {
      const contentTaint = argTaints[0] || kwTaints.get('content') || kwTaints.get('text') || kwTaints.get('body') || kwTaints.get('response') || null;
      const contentNode = call.args[0] || getKeywordArg(call, 'content') || getKeywordArg(call, 'text') || getKeywordArg(call, 'body');
      const contentTypeLit = ['content_type', 'mimetype', 'media_type'].map((k) => extractConstString(getKeywordArg(call, k)) || '').join('');
      const isPlainOrJson = contentTypeLit && !contentTypeLit.includes('html');
      if (contentTaint && !isPlainOrJson) {
        if (contentTaint.sanitizers.has('html_escape') || contentTaint.sanitizers.has('int_cast') || contentTaint.sanitizers.has('strict_allowlist')) {
          this.findingsSuppressedBySanitizer++;
          return;
        }
        // Flask and Django send a plain string as HTML, aiohttp and Starlette do not.
        const echoed = /^(?:HttpResponse|make_response|Response)$/.test(shortName) && !/^(?:aiohttp|starlette|fastapi|rest_framework)/.test(resolvedDotted) && this.echoes(contentNode, fn, mod) && !this.namesOtherType(fn, mod);
        const looksHtml =
          echoed ||
          shortName === 'HTMLResponse' ||
          contentTypeLit.includes('html') ||
          contentTaint.hasHtml === true ||
          (contentNode ? this.nodeContainsHtmlLiteral(contentNode) : false) ||
          contentTaint.steps.some((s) => looksLikeHtmlTemplate(s.snippet));

        if (looksHtml) {
          this.emitFinding({
            ruleId: 'PY-XSS',
            vulnFamily: 'xss',
            sinkKey: `${rawDotted}@${line}`,
            title: `Reflected Cross-Site Scripting (XSS) in ${rawDotted}()`,
            description: `Untrusted input from ${contentTaint.sourceLabel} is interpolated directly into an HTML response passed to \`${rawDotted}()\` without HTML escaping.`,
            vulnerabilityCategory: 'Cross-Site Scripting (XSS)',
            cweId: 'CWE-79',
            owaspCategory: 'A03:2021 - Injection',
            severity: 'High',
            confidence: contentTaint.certainty === 'definite' ? 'High' : 'Medium',
            verificationStatus: contentTaint.certainty === 'definite' ? 'Confirmed' : 'Strong Evidence',
            verificationRationale: `Python AST taint analysis traced unescaped input ${contentTaint.sourceLabel} into HTML response ${rawDotted}() at ${mod.file}:${line}.`,
            file: mod.file,
            line,
            taint: contentTaint,
            sinkLabel: `${rawDotted}()`,
            framework: fw,
            remediation:
              'Escape untrusted values with `html.escape()` or render through an auto-escaping Jinja2/Django template.',
            remediationAfter: `return HTMLResponse(f"<p>{html.escape(name)}</p>")`,
          });
        }
      }
      return;
    }

    // Jinja2 `Environment(autoescape=False)`
    if (resolvedDotted === 'jinja2.Environment' || shortName === 'Environment') {
      const autoescapeNode = getKeywordArg(call, 'autoescape');
      if (autoescapeNode && extractConstBool(autoescapeNode) === false) {
        this.emitConfigFinding({
          ruleId: 'PY-XSS',
          vulnFamily: 'xss',
          sinkKey: `jinja2-autoescape-false@${line}`,
          title: 'Jinja2 Environment Configured with autoescape=False',
          description:
            'Jinja2 `Environment` explicitly disables HTML auto-escaping (`autoescape=False`), exposing all rendered template variables to Cross-Site Scripting.',
          vulnerabilityCategory: 'Cross-Site Scripting (XSS)',
          cweId: 'CWE-79',
          owaspCategory: 'A03:2021 - Injection',
          severity: 'High',
          confidence: 'High',
          verificationStatus: 'Confirmed',
          verificationRationale: `Python AST confirmed \`Environment(autoescape=False)\` at ${mod.file}:${line}.`,
          file: mod.file,
          line,
          framework: fw,
          remediation: 'Enable `autoescape=select_autoescape(["html", "xml"])` or `autoescape=True`.',
          remediationAfter: `env = Environment(loader=..., autoescape=select_autoescape(["html", "xml"]))`,
        });
      }
      return;
    }

    // ── Rule J: Open Redirect (`PY-OPEN-REDIRECT`) ──────────────────────────
    const isRedirectSink =
      (rawDotted === 'self.redirect' && isRequestHandlerClass(mod, fn.className)) ||
      resolvedDotted === 'flask.redirect' ||
      resolvedDotted === 'django.shortcuts.redirect' ||
      resolvedDotted === 'django.http.HttpResponseRedirect' ||
      resolvedDotted === 'fastapi.responses.RedirectResponse' ||
      resolvedDotted === 'starlette.responses.RedirectResponse' ||
      shortName === 'HttpResponseRedirect' ||
      shortName === 'RedirectResponse' ||
      (shortName === 'redirect' &&
        Array.from(mod.imports.values()).some((i) => /^(?:flask|django)/.test(i.rawModule)));

    // The request's own URL already names this host.
    const ownUrl = /^request\.(?:url|base_url|build_absolute_uri)$/.test(getDottedName(call.args[0]?._type === 'Call' ? (call.args[0] as PyCall).func : call.args[0]) || '') &&
      !(call.args[0]?._type === 'Call' && (call.args[0] as PyCall).args.length);
    // Back to where the form was: no link reaches a view that only takes POST. A GET address sends visitors of another site on to that site.
    const wayBack = fn.decorators.some((d) => /(?:^|\.)(?:require_POST|post)$/.test(d.rawName) || (!!d.callNode && /\(\s*\[\s*['"]POST['"]\s*\]|methods\s*=\s*[[(]\s*['"]POST['"]\s*,?\s*[\])]/.test(getPySnippet(mod.parsed.lines, d.callNode.lineno || fn.line)))) && /^request\.(?:headers|META)(?:\.get)?[[(]['"](?:HTTP_)?REFERER['"]|^request\.referrer\b/i.test(getPySnippet(mod.parsed.lines, line).split(/redirect\w*\(/i)[1] ?? '');
    if (isRedirectSink && !ownUrl && !wayBack) {
      const targetTaint = argTaints[0] || kwTaints.get('url') || kwTaints.get('location') || null;
      if (targetTaint) {
        if (isGuardedRedirect(targetTaint) || targetTaint.isFixedHostUrl) {
          this.findingsSuppressedBySanitizer++;
          return;
        }
        const hasPartialNetlocGuard = targetTaint.sanitizers.has('partial_url_netloc_guard');
        if (hasPartialNetlocGuard) {
          this.emitFinding({
            ruleId: 'PY-OPEN-REDIRECT',
            vulnFamily: 'open-redirect',
            sinkKey: `${rawDotted}@${line}`,
            title: `Partial Redirect Validation (netloc-only check) via ${rawDotted}()`,
            description: `Redirect destination from ${targetTaint.sourceLabel} is checked with \`urlsplit/urlparse(...).netloc\`, which blocks standard external hosts (e.g. \`https://evil.com\`, \`//evil.com\`), but does not also reject backslashes (\`/\\\\evil.com\`) or non-empty schemes (\`https:evil.com\`). Modern browsers normalize backslashes in relative Location headers when Werkzeug \`autocorrect_location_header=False\`.`,
            vulnerabilityCategory: 'Open Redirect',
            cweId: 'CWE-601',
            owaspCategory: 'A01:2021 - Broken Access Control',
            severity: 'Low',
            confidence: 'Medium',
            verificationStatus: 'Needs Review',
            verificationRationale: `Python AST observed a \`urlsplit/urlparse(...).netloc\` check guarding ${rawDotted}() at ${mod.file}:${line}, but did not observe backslash rejection (\`\\\\\`) and empty-scheme verification. Exploitability depends on Werkzeug/reverse-proxy Location header normalization and browser behavior.`,
            file: mod.file,
            line,
            taint: targetTaint,
            sinkLabel: `${rawDotted}()`,
            framework: fw,
            remediation:
              'Normalize backslashes and verify both `scheme == ""` and `netloc == ""` (and that the path starts with a single `/` and not `//`), or validate against an explicit host allowlist.',
            remediationAfter: `candidate = (next_url or "").replace("\\\\", "")\nparsed = urlsplit(candidate)\nif parsed.scheme != "" or parsed.netloc != "" or not candidate.startswith("/") or candidate.startswith("//"):\n    candidate = "/"\nreturn redirect(candidate)`,
          });
          return;
        }
        this.emitFinding({
          ruleId: 'PY-OPEN-REDIRECT',
          vulnFamily: 'open-redirect',
          sinkKey: `${rawDotted}@${line}`,
          title: `Unvalidated Open Redirect via ${rawDotted}()`,
          description: `Attacker-controlled redirect destination from ${targetTaint.sourceLabel} is passed to \`${rawDotted}()\` without host or relative-path validation, enabling phishing and OAuth token theft.`,
          vulnerabilityCategory: 'Open Redirect',
          cweId: 'CWE-601',
          owaspCategory: 'A01:2021 - Broken Access Control',
          severity: 'Medium',
          confidence: targetTaint.certainty === 'definite' ? 'High' : 'Medium',
          verificationStatus: targetTaint.certainty === 'definite' ? 'Confirmed' : 'Strong Evidence',
          verificationRationale: `Python AST taint analysis traced ${targetTaint.sourceLabel} into redirect sink ${rawDotted}() at ${mod.file}:${line} without an allowed-host check.`,
          file: mod.file,
          line,
          taint: targetTaint,
          sinkLabel: `${rawDotted}()`,
          framework: fw,
          remediation:
            'Validate redirect URLs against an explicit allowlist or use Django `url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()})` / ensure the parsed URL has empty `scheme` and `netloc` and no backslashes.',
          remediationAfter: `if not url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}):\n    next_url = "/"\nreturn redirect(next_url)`,
        });
      }
      return;
    }
  }

  /** The name is only ever given values that pass the test. */
  private assignedValue(fn: PyFunctionSymbol, name: string, test: (n: PyAstNode | undefined) => boolean): boolean {
    const values: PyAstNode[] = [];
    walkPyAst(fn.node, (n) => {
      if (n._type === 'Assign' && (n as PyAssign).targets.some((t) => t._type === 'Name' && (t as PyName).id === name)) values.push((n as PyAssign).value);
    });
    return values.length > 0 && values.every(test);
  }

  /** `return request.args["q"]`: the caller's own text, sent back as it came. JSON values and whole forms are not text. */
  private echoes(node: PyAstNode | undefined, fn: PyFunctionSymbol, mod: PyModuleInfo, depth = 0): boolean {
    if (!node || depth > 4) return false;
    const again = (n: PyAstNode | undefined) => this.echoes(n, fn, mod, depth + 1);
    const source = this.detectDirectSource(node, mod, fn, node.lineno || fn.line);
    if (source) return /^HTTP (?:input `request\.(?:args|form|values|headers|cookies|GET|POST|COOKIES|META)(?:\.get\(|\[)|raw body|input `request\.body`|payload `request\.data`)/.test(source.sourceLabel);
    if (node._type === 'Name') return this.assignedValue(fn, (node as PyName).id, (n) => again(n));
    if (node._type === 'BoolOp') return again((node as PyBoolOp).values[0]);
    if (node._type === 'IfExp') return again((node as PyIfExp).body);
    const func = node._type === 'Call' ? (node as PyCall).func : undefined;
    if (func?._type === 'Name') return (func as PyName).id === 'str' && again((node as PyCall).args[0]);
    return func?._type === 'Attribute' && /^(?:strip|lower|upper|title|replace|decode)$/.test((func as { attr?: string }).attr || '') && again((func as unknown as { value: PyAstNode }).value);
  }

  /** The function says somewhere that it answers with something other than HTML. */
  private namesOtherType(fn: PyFunctionSymbol, mod: PyModuleInfo): boolean {
    return /['"](?:text\/(?!html)|application\/|image\/)[\w.+-]+/.test(codeLines(mod.parsed).slice(fn.line - 1, fn.endLine).join('\n'));
  }

  private checkDirectHtmlReturnSink(
    ret: PyReturn,
    valTaint: PyTaintState,
    mod: PyModuleInfo,
    fn: PyFunctionSymbol,
    fw: PythonFrameworkKind,
  ): void {
    // FastAPI answers with JSON unless the route names an HTML response class.
    const htmlRoute = fn.decorators.some((d) => d.callNode && /HTMLResponse$/.test(getDottedName(getKeywordArg(d.callNode, 'response_class')) || ''));
    if (fw !== 'Flask' && !htmlRoute) return;
    if (valTaint.sanitizers.has('html_escape') || valTaint.sanitizers.has('int_cast') || valTaint.sanitizers.has('strict_allowlist')) {
      this.findingsSuppressedBySanitizer++;
      return;
    }
    const valNode = ret.value;
    if (!valNode) return;
    // A string built in the view is served as HTML even without a tag in it.
    const text = (n: PyAstNode | undefined) => n?._type === 'JoinedStr' || (n?._type === 'BinOp' && (n as PyBinOp).op === 'Add' && [(n as PyBinOp).left, (n as PyBinOp).right].some((s) => extractConstString(s) !== null));
    const first = valNode._type === 'Tuple' && (valNode as PyListOrTuple).elts.length === 2 ? (valNode as PyListOrTuple).elts[0] : valNode;
    const built = htmlRoute || text(first) || (this.echoes(first, fn, mod) && !this.namesOtherType(fn, mod)) || (valNode._type === 'Name' && this.assignedValue(fn, (valNode as PyName).id, text));
    if (built || valTaint.hasHtml || this.nodeContainsHtmlLiteral(valNode) || valTaint.steps.some((s) => looksLikeHtmlTemplate(s.snippet))) {
      const line = ret.lineno || fn.line;
      this.emitFinding({
        ruleId: 'PY-XSS',
        vulnFamily: 'xss',
        sinkKey: `flask-html-return@${line}`,
        title: `Reflected Cross-Site Scripting (XSS) via raw HTML return in ${fw} route`,
        description: `${fw} route \`${fn.qualifiedName}\` directly returns an HTML string containing unescaped input from ${valTaint.sourceLabel}.`,
        vulnerabilityCategory: 'Cross-Site Scripting (XSS)',
        cweId: 'CWE-79',
        owaspCategory: 'A03:2021 - Injection',
        severity: 'High',
        confidence: valTaint.certainty === 'definite' ? 'High' : 'Medium',
        verificationStatus: valTaint.certainty === 'definite' ? 'Confirmed' : 'Strong Evidence',
        verificationRationale: `Python AST taint analysis traced unescaped input ${valTaint.sourceLabel} directly into a raw HTML return value at ${mod.file}:${line}.`,
        file: mod.file,
        line,
        taint: valTaint,
        sinkLabel: `return HTML (${fn.qualifiedName})`,
        framework: fw,
        remediation:
          'Escape user-supplied strings with `markupsafe.escape()` or render through a Jinja2 template file using `render_template()`.',
        remediationAfter: `return f"<h1>Hello {escape(name)}</h1>"`,
      });
    }
  }

  // ── Rule L: Insecure Configuration Analysis ───────────────────────────────

  private analyzeModuleConfigAndTopLevel(mod: PyModuleInfo, fw: PythonFrameworkKind): void {
    if (!mod.parsed.ok || !mod.parsed.ast) return;
    const lowerFile = mod.file.toLowerCase();
    const isTestFile = /(?:^|\/)(?:tests?|specs?)\/|(?:^|\/)test_[^/]+\.py$|_test\.py$/.test(lowerFile);
    if (isTestFile || isNotShipped(mod.file)) return;

    const isSettingsLike =
      /(?:settings|config|conf|app|main|wsgi|asgi)\.py$/.test(lowerFile) ||
      /(?:^|\/)(?:settings|config|conf)\/(?:prod|production|staging|base|common|local|dev|development)\.py$/.test(lowerFile);

    // 1. Django / Flask top-level config constants
    const debugAssign = mod.topLevelAssigns.get('DEBUG');
    if (debugAssign && isSettingsLike) {
      const boolVal = extractConstBool(debugAssign.value);
      if (boolVal === true) {
        this.emitConfigFinding({
          ruleId: 'PY-INSECURE-CONFIG',
          vulnFamily: 'insecure-config-debug',
          sinkKey: `DEBUG=True@${debugAssign.line}`,
          title: 'Hardcoded DEBUG = True in Python Application Settings',
          description:
            'Setting `DEBUG = True` unconditionally exposes interactive tracebacks, environment variables, and internal source code in error responses.',
          vulnerabilityCategory: 'Security Misconfiguration',
          cweId: 'CWE-489',
          owaspCategory: 'A05:2021 - Security Misconfiguration',
          severity: 'Medium',
          confidence: 'High',
          verificationStatus: 'Confirmed',
          verificationRationale: `Python AST verified hardcoded \`DEBUG = True\` in ${mod.file}:${debugAssign.line}.`,
          file: mod.file,
          line: debugAssign.line,
          framework: fw,
          remediation: 'Read DEBUG from an environment variable defaulting to False: `DEBUG = os.environ.get("DEBUG", "false").lower() == "true"`.',
          remediationAfter: `DEBUG = os.environ.get("DJANGO_DEBUG", "false").lower() == "true"`,
        });
      }
    }

    const allowedHosts = mod.topLevelAssigns.get('ALLOWED_HOSTS');
    if (allowedHosts && (allowedHosts.value._type === 'List' || allowedHosts.value._type === 'Tuple')) {
      const elts = (allowedHosts.value as PyListOrTuple).elts || [];
      if (elts.some((e) => extractConstString(e) === '*')) {
        this.emitConfigFinding({
          ruleId: 'PY-INSECURE-CONFIG',
          vulnFamily: 'insecure-config-hosts',
          sinkKey: `ALLOWED_HOSTS=*@${allowedHosts.line}`,
          title: 'Wildcard Django ALLOWED_HOSTS = ["*"]',
          description:
            'Allowing all Host headers (`ALLOWED_HOSTS = ["*"]`) disables Django HTTP Host header validation and enables Host header / password-reset poisoning attacks.',
          vulnerabilityCategory: 'Security Misconfiguration',
          cweId: 'CWE-644',
          owaspCategory: 'A05:2021 - Security Misconfiguration',
          severity: 'Medium',
          confidence: 'High',
          verificationStatus: 'Confirmed',
          verificationRationale: `Python AST verified \`ALLOWED_HOSTS\` contains wildcard \`"*"\` at ${mod.file}:${allowedHosts.line}.`,
          file: mod.file,
          line: allowedHosts.line,
          framework: fw === 'General Python' ? 'Django' : fw,
          remediation: 'Restrict `ALLOWED_HOSTS` to explicit production domain names loaded from trusted deployment configuration.',
          remediationAfter: `ALLOWED_HOSTS = ["app.example.com"]`,
        });
      }
    }

    // Django CORS wildcard + credentials
    const corsAll =
      mod.topLevelAssigns.get('CORS_ALLOW_ALL_ORIGINS') || mod.topLevelAssigns.get('CORS_ORIGIN_ALLOW_ALL');
    const corsCreds = mod.topLevelAssigns.get('CORS_ALLOW_CREDENTIALS');
    if (corsAll && extractConstBool(corsAll.value) === true && corsCreds && extractConstBool(corsCreds.value) === true) {
      this.emitConfigFinding({
        ruleId: 'PY-INSECURE-CONFIG',
        vulnFamily: 'cors-wildcard-creds',
        sinkKey: `django-cors-wildcard-creds@${corsAll.line}`,
        title: 'Permissive CORS Wildcard Combined with Credentials Enabled',
        description:
          '`CORS_ALLOW_ALL_ORIGINS = True` combined with `CORS_ALLOW_CREDENTIALS = True` allows arbitrary third-party origins to send credentialed cross-origin requests and read authenticated API responses.',
        vulnerabilityCategory: 'CORS Misconfiguration',
        cweId: 'CWE-942',
        owaspCategory: 'A05:2021 - Security Misconfiguration',
        severity: 'High',
        confidence: 'High',
        verificationStatus: 'Confirmed',
        verificationRationale: `Python AST verified both wildcard origin allowance and credentials enabled in ${mod.file}.`,
        file: mod.file,
        line: corsAll.line,
        framework: fw === 'General Python' ? 'Django' : fw,
        remediation: 'Replace `CORS_ALLOW_ALL_ORIGINS = True` with an explicit `CORS_ALLOWED_ORIGINS` allowlist.',
        remediationAfter: `CORS_ALLOWED_ORIGINS = ["https://app.example.com"]\nCORS_ALLOW_CREDENTIALS = True`,
      });
    }

    // Django insecure cookie flags
    for (const cookieFlag of ['SESSION_COOKIE_HTTPONLY', 'SESSION_COOKIE_SECURE', 'CSRF_COOKIE_SECURE']) {
      const assign = mod.topLevelAssigns.get(cookieFlag);
      if (assign && extractConstBool(assign.value) === false) {
        this.emitConfigFinding({
          ruleId: 'PY-INSECURE-CONFIG',
          vulnFamily: `insecure-cookie-${cookieFlag.toLowerCase()}`,
          sinkKey: `${cookieFlag}=False@${assign.line}`,
          title: `Insecure Cookie Security Flag: ${cookieFlag} = False`,
          description: `Explicitly setting \`${cookieFlag} = False\` weakens session/CSRF cookie protection against XSS theft or plaintext network interception.`,
          vulnerabilityCategory: 'Insecure Cookie Configuration',
          cweId: 'CWE-614',
          owaspCategory: 'A05:2021 - Security Misconfiguration',
          severity: 'Medium',
          confidence: 'High',
          verificationStatus: 'Confirmed',
          verificationRationale: `Python AST verified \`${cookieFlag} = False\` at ${mod.file}:${assign.line}.`,
          file: mod.file,
          line: assign.line,
          framework: fw === 'General Python' ? 'Django' : fw,
          remediation: `Set \`${cookieFlag} = True\` in production settings.`,
          remediationAfter: `${cookieFlag} = True`,
        });
      }
    }

    // 2. AST call checks across the module for `app.run(debug=True)`, FastAPI/Flask wildcard CORS + credentials, Jinja2 autoescape=False
    walkPyAst(mod.parsed.ast, (node) => {
      if (node._type !== 'Call') return;
      const call = node as PyCall;
      const dotted = getDottedName(call.func) || '';
      const short = dotted.split('.').pop() || '';
      const line = call.lineno || 1;

      // Flask `app.run(debug=True)`
      if (short === 'run' && dotted.endsWith('.run')) {
        const dbg = getKeywordArg(call, 'debug');
        if (dbg && extractConstBool(dbg) === true) {
          this.emitConfigFinding({
            ruleId: 'PY-INSECURE-CONFIG',
            vulnFamily: 'flask-debug-true',
            sinkKey: `app.run(debug=True)@${line}`,
            title: 'Flask Application Started with debug=True (Interactive Werkzeug Debugger)',
            description:
              'Running Flask with `debug=True` enables the interactive Werkzeug debugger, which can expose arbitrary Python code execution if reachable over the network.',
            vulnerabilityCategory: 'Security Misconfiguration',
            cweId: 'CWE-489',
            owaspCategory: 'A05:2021 - Security Misconfiguration',
            severity: 'High',
            confidence: 'High',
            verificationStatus: 'Strong Evidence',
            verificationRationale: `Python AST detected \`${dotted}(..., debug=True)\` at ${mod.file}:${line}. Verify this entrypoint is never used in production.`,
            file: mod.file,
            line,
            framework: 'Flask',
            remediation: 'Remove `debug=True` and serve production Flask apps behind Gunicorn/uWSGI with debug disabled.',
            remediationAfter: `app.run(host="127.0.0.1", debug=False)`,
          });
        }
      }

      // FastAPI `app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)`
      if (short === 'add_middleware' && call.args[0] && (getDottedName(call.args[0]) || '').includes('CORSMiddleware')) {
        const origins = getKeywordArg(call, 'allow_origins');
        const creds = getKeywordArg(call, 'allow_credentials');
        const hasWildcard =
          extractConstString(origins) === '*' ||
          (origins &&
            (origins._type === 'List' || origins._type === 'Tuple') &&
            ((origins as PyListOrTuple).elts || []).some((e) => extractConstString(e) === '*'));
        if (hasWildcard && extractConstBool(creds) === true) {
          this.emitConfigFinding({
            ruleId: 'PY-INSECURE-CONFIG',
            vulnFamily: 'cors-wildcard-creds',
            sinkKey: `fastapi-cors-wildcard-creds@${line}`,
            title: 'FastAPI CORSMiddleware Configured with Wildcard Origin and Credentials',
            description:
              '`CORSMiddleware` enables both `allow_origins=["*"]` and `allow_credentials=True`, permitting untrusted origins to issue credentialed requests.',
            vulnerabilityCategory: 'CORS Misconfiguration',
            cweId: 'CWE-942',
            owaspCategory: 'A05:2021 - Security Misconfiguration',
            severity: 'High',
            confidence: 'High',
            verificationStatus: 'Confirmed',
            verificationRationale: `Python AST verified \`CORSMiddleware\` with wildcard origin and \`allow_credentials=True\` at ${mod.file}:${line}.`,
            file: mod.file,
            line,
            framework: 'FastAPI',
            remediation: 'Specify explicit trusted origins in `allow_origins` whenever `allow_credentials=True`.',
            remediationAfter: `app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True)`,
          });
        }
      }

      // Flask-CORS `CORS(app, origins="*", supports_credentials=True)`
      if (short === 'CORS') {
        const origins = getKeywordArg(call, 'origins');
        const creds = getKeywordArg(call, 'supports_credentials');
        const hasWildcard =
          !origins ||
          extractConstString(origins) === '*' ||
          (origins &&
            (origins._type === 'List' || origins._type === 'Tuple') &&
            ((origins as PyListOrTuple).elts || []).some((e) => extractConstString(e) === '*'));
        if (hasWildcard && extractConstBool(creds) === true) {
          this.emitConfigFinding({
            ruleId: 'PY-INSECURE-CONFIG',
            vulnFamily: 'cors-wildcard-creds',
            sinkKey: `flask-cors-wildcard-creds@${line}`,
            title: 'Flask-CORS Configured with Wildcard Origin and supports_credentials=True',
            description:
              'Flask-CORS permits wildcard origins while `supports_credentials=True`, allowing cross-site credentialed API reads.',
            vulnerabilityCategory: 'CORS Misconfiguration',
            cweId: 'CWE-942',
            owaspCategory: 'A05:2021 - Security Misconfiguration',
            severity: 'High',
            confidence: 'High',
            verificationStatus: 'Confirmed',
            verificationRationale: `Python AST verified \`CORS(..., supports_credentials=True)\` with wildcard origin at ${mod.file}:${line}.`,
            file: mod.file,
            line,
            framework: 'Flask',
            remediation: 'Restrict `origins` to an explicit trusted list when `supports_credentials=True`.',
            remediationAfter: `CORS(app, origins=["https://app.example.com"], supports_credentials=True)`,
          });
        }
      }

      // Top-level Jinja2 `Environment(autoescape=False)`
      if (short === 'Environment') {
        const autoescape = getKeywordArg(call, 'autoescape');
        if (autoescape && extractConstBool(autoescape) === false) {
          this.emitConfigFinding({
            ruleId: 'PY-XSS',
            vulnFamily: 'xss',
            sinkKey: `jinja2-autoescape-false@${line}`,
            title: 'Jinja2 Environment Configured with autoescape=False',
            description:
              'Jinja2 `Environment` explicitly disables HTML auto-escaping (`autoescape=False`), exposing rendered HTML templates to XSS.',
            vulnerabilityCategory: 'Cross-Site Scripting (XSS)',
            cweId: 'CWE-79',
            owaspCategory: 'A03:2021 - Injection',
            severity: 'High',
            confidence: 'High',
            verificationStatus: 'Confirmed',
            verificationRationale: `Python AST confirmed \`Environment(autoescape=False)\` at ${mod.file}:${line}.`,
            file: mod.file,
            line,
            framework: fw,
            remediation: 'Enable `autoescape=select_autoescape(["html", "xml"])` or `autoescape=True`.',
            remediationAfter: `env = Environment(autoescape=select_autoescape(["html", "xml"]))`,
          });
        }
      }
    });
  }

  private nodeContainsText(node: PyAstNode, pattern: RegExp): boolean {
    let found = false;
    walkPyAst(node, (n) => {
      if (pattern.test(extractConstString(n) ?? '')) found = true;
      return !found;
    });
    return found;
  }

  private nodeContainsSqlLiteral(node: PyAstNode): boolean {
    let found = false;
    walkPyAst(node, (n) => {
      if (found) return false;
      const lit = extractConstString(n);
      if (lit && isSqlStringLiteral(lit)) {
        found = true;
        return false;
      }
    });
    return found;
  }

  private nodeContainsHtmlLiteral(node: PyAstNode): boolean {
    let found = false;
    walkPyAst(node, (n) => {
      if (found) return false;
      const lit = extractConstString(n);
      if (lit && looksLikeHtmlTemplate(lit)) {
        found = true;
        return false;
      }
    });
    return found;
  }

  private emitFinding(params: {
    ruleId: string;
    vulnFamily: string;
    sinkKey: string;
    title: string;
    description: string;
    vulnerabilityCategory: string;
    cweId: string;
    owaspCategory: string;
    severity: Severity;
    confidence: Confidence;
    verificationStatus: VerificationStatus;
    verificationRationale: string;
    file: string;
    line: number;
    taint: PyTaintState;
    sinkLabel: string;
    framework: PythonFrameworkKind;
    remediation: string;
    remediationAfter: string;
  }): void {
    const dedupKey = `${params.file}::${params.vulnFamily}::${params.sinkKey}`;
    if (this.seenEmissionKeys.has(dedupKey)) return;
    this.seenEmissionKeys.add(dedupKey);

    const mod = this.graph.modules.get(params.file);
    const content = mod?.parsed.content || '';
    const sinkFileObj = { path: params.file, content, size: Buffer.byteLength(content, 'utf8') };
    const sinkSnippet = getPySnippet(mod?.parsed.lines || [], params.line);

    const taintPath: TaintStep[] = [
      ...params.taint.steps,
      {
        role: 'sink',
        label: params.sinkLabel,
        file: params.file,
        line: params.line,
        snippet: sinkSnippet,
      },
    ];

    const additionalEvidence = [];
    if (params.taint.sourceFile !== params.file || params.taint.sourceLine !== params.line) {
      const srcMod = this.graph.modules.get(params.taint.sourceFile);
      if (srcMod) {
        const srcFileObj = {
          path: params.taint.sourceFile,
          content: srcMod.parsed.content,
          size: Buffer.byteLength(srcMod.parsed.content, 'utf8'),
        };
        additionalEvidence.push(
          buildCodeEvidence(srcFileObj, params.taint.sourceLine, 'Python Cross-File Taint Engine', {
            note: `Untrusted source: ${params.taint.sourceLabel}`,
          }),
        );
      }
    }

    this.detections.push({
      ruleId: params.ruleId,
      vulnFamily: params.vulnFamily,
      sinkKey: params.sinkKey,
      title: params.title,
      description: params.description,
      vulnerabilityCategory: params.vulnerabilityCategory,
      cweId: params.cweId,
      owaspCategory: params.owaspCategory,
      severity: params.severity,
      confidence: params.confidence,
      verificationStatus: params.verificationStatus,
      verificationRationale: params.verificationRationale,
      engine: 'Python Cross-File Taint Engine',
      file: params.file,
      line: params.line,
      evidence: buildCodeEvidence(sinkFileObj, params.line, 'Python Cross-File Taint Engine', {
        note: `Sink: ${params.sinkLabel}`,
      }),
      additionalEvidence,
      perspectives: getRulePerspectives(params.ruleId),
      userFriendlyExplanation: params.description,
      technicalExplanation: `Data-flow trace (${taintPath.length} step(s)): ${taintPath.map((s) => `${s.label} (${s.file}:${s.line})`).join(' -> ')}.`,
      attackScenario: `An attacker supplies a crafted payload via ${params.taint.sourceLabel}, which propagates into ${params.sinkLabel} at ${params.file}:${params.line}.`,
      potentialImpact: `Exploitation of ${params.vulnerabilityCategory} (${params.cweId}) can compromise application integrity, sensitive data, or server execution.`,
      recommendedRemediation: params.remediation,
      remediationExample: {
        beforeLabel: 'Recommended Python remediation pattern',
        afterCode: params.remediationAfter,
      },
      verificationMethod: 'Python 3 AST inter-procedural cross-file taint analysis',
      references: [
        { standard: 'CWE', id: params.cweId, label: `${params.cweId}: ${params.vulnerabilityCategory}` },
        { standard: 'OWASP', id: params.owaspCategory.split(' ')[0], label: params.owaspCategory },
      ],
      affectedComponents: [params.file, ...(params.taint.sourceFile !== params.file ? [params.taint.sourceFile] : [])],
      taintPath,
      language: 'python',
      framework: params.framework,
    });
  }

  private emitConfigFinding(params: {
    ruleId: string;
    vulnFamily: string;
    sinkKey: string;
    title: string;
    description: string;
    vulnerabilityCategory: string;
    cweId: string;
    owaspCategory: string;
    severity: Severity;
    confidence: Confidence;
    verificationStatus: VerificationStatus;
    verificationRationale: string;
    file: string;
    line: number;
    framework: PythonFrameworkKind;
    remediation: string;
    remediationAfter: string;
  }): void {
    const dedupKey = `${params.file}::${params.vulnFamily}::${params.sinkKey}`;
    if (this.seenEmissionKeys.has(dedupKey)) return;
    this.seenEmissionKeys.add(dedupKey);

    const mod = this.graph.modules.get(params.file);
    const content = mod?.parsed.content || '';
    const cfgFileObj = { path: params.file, content, size: Buffer.byteLength(content, 'utf8') };

    this.detections.push({
      ruleId: params.ruleId,
      vulnFamily: params.vulnFamily,
      sinkKey: params.sinkKey,
      title: params.title,
      description: params.description,
      vulnerabilityCategory: params.vulnerabilityCategory,
      cweId: params.cweId,
      owaspCategory: params.owaspCategory,
      severity: params.severity,
      confidence: params.confidence,
      verificationStatus: params.verificationStatus,
      verificationRationale: params.verificationRationale,
      engine: 'Python AST Security Engine',
      file: params.file,
      line: params.line,
      evidence: buildCodeEvidence(cfgFileObj, params.line, 'Python AST Security Engine'),
      perspectives: getRulePerspectives(params.ruleId),
      userFriendlyExplanation: params.description,
      technicalExplanation: params.verificationRationale,
      attackScenario: `An attacker exploits the insecure configuration in ${params.file}:${params.line} (${params.title}).`,
      potentialImpact: `Weakens application security posture (${params.cweId}) in production deployments.`,
      recommendedRemediation: params.remediation,
      remediationExample: {
        beforeLabel: 'Recommended Python configuration',
        afterCode: params.remediationAfter,
      },
      verificationMethod: 'Python 3 AST static configuration inspection',
      references: [
        { standard: 'CWE', id: params.cweId, label: `${params.cweId}: ${params.vulnerabilityCategory}` },
        { standard: 'OWASP', id: params.owaspCategory.split(' ')[0], label: params.owaspCategory },
      ],
      affectedComponents: [params.file],
      language: 'python',
      framework: params.framework,
    });
  }
}

export function runPythonTaintAnalysis(graph: PythonProjectGraph): PythonTaintAnalysisResult {
  const start = Date.now();
  const session = new PythonTaintSession(graph);
  session.analyzeProject();
  return {
    tracedPayloads: session.tracedPayloads,
    clearedSql: session.clearedSql,
    detections: session.detections,
    crossFileFlowsFollowed: session.crossFileFlowsFollowed,
    flowsSkippedDueToBudgets: session.flowsSkippedDueToBudgets,
    findingsSuppressedBySanitizer: session.findingsSuppressedBySanitizer,
    functionsAnalyzed: session.analyzedFunctions.size,
    requestSourcesSeen: session.requestSourcesSeen,
    budgetExhaustionReasons: Array.from(session.budgetExhaustionReasons),
    taintDurationMs: Date.now() - start,
  };
}
