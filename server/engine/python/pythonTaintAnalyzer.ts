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
]);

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
  merged.isFixedHostUrl = a.isFixedHostUrl && b.isFixedHostUrl;
  merged.safeKeys = a.safeKeys && b.safeKeys;
  merged.cleanFields = a.cleanFields && b.cleanFields && new Set([...a.cleanFields].filter((f) => b.cleanFields!.has(f)));
  if (a.isUploadFilename || b.isUploadFilename) merged.isUploadFilename = true;
  if (a.isStructuredDict || b.isStructuredDict) merged.isStructuredDict = true;
  if (a.hasSqlKeyword || b.hasSqlKeyword) merged.hasSqlKeyword = true;
  if (a.hasHtml || b.hasHtml) merged.hasHtml = true;
  return merged;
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
function requestName(node: PyAstNode | null | undefined): string {
  const name = (getDottedName(node) || '')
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
    const leftName = getDottedName(cmp.left);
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
    if (dotted === 'os.path.isabs' && getDottedName(call.args[0])) {
      effects.push({ varName: getDottedName(call.args[0])!, tag: 'not_absolute', positiveBranchSafe: false });
    }
    // `re.fullmatch(...)` / `re.match(r'^[...]+$', x)`
    if (dotted === 're.fullmatch' || dotted === 're.match' || short === 'fullmatch' || short === 'match') {
      const given = call.args.length >= 2 ? call.args[1] : call.args[0];
      // `re.fullmatch(p, name or "")` tests the name.
      const either = given?._type === 'BoolOp' && (given as PyBoolOp).op === 'Or' ? (given as PyBoolOp).values : null;
      const targetArg = either?.length === 2 && extractConstString(either[1]) === '' ? either[0] : given;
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
    if (
      short === 'url_has_allowed_host_and_scheme' ||
      short === 'is_safe_url' ||
      short === 'is_valid_redirect' ||
      short === 'is_allowed_url' ||
      short === 'validate_url'
    ) {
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

  analyzeProject(): void {
    // 1. Analyze every discovered Flask / Django / FastAPI route handler as an entry point
    const analyzedEntryIds = new Set<string>();
    for (const route of this.graph.routes) {
      if (!route.handlerFunction) continue;
      analyzedEntryIds.add(route.handlerFunction.id);
      const initEnv = this.buildRouteInitialEnv(route);
      this.analyzeFunctionBody(route.handlerFunction, initEnv, {
        framework: route.framework,
        depth: 0,
        callStack: new Set([route.handlerFunction.id]),
        isRouteEntry: true,
        urlSourceVars: new Map(),
        constStrings: new Map(),
      });
    }

    // 2. Analyze standalone functions & methods that directly read request.* / input() / sys.argv
    for (const mod of this.graph.modules.values()) {
      if (!mod.parsed.ok || !mod.parsed.ast) continue;
      const fw = this.inferModuleFramework(mod);
      for (const fn of mod.allFunctions) {
        if (analyzedEntryIds.has(fn.id)) continue;
        const resolverEnv = this.buildResolverEnv(fn, mod);
        const handed = resolverEnv ? null : this.handlerParamEnv(fn, mod);
        if (resolverEnv || handed || this.functionDirectlyReadsWebOrCliInput(fn, mod)) {
          const initEnv = resolverEnv ?? handed ?? new Map<string, PyTaintState>();
          this.analyzeFunctionBody(fn, initEnv, {
            framework: fw,
            depth: 0,
            callStack: new Set([fn.id]),
            isRouteEntry: false,
            urlSourceVars: new Map(),
            constStrings: new Map(),
          });
        }
      }

      // 3. Top-level insecure config & direct module-level dangerous patterns (Rule L + top-level sinks)
      this.analyzeModuleConfigAndTopLevel(mod, fw);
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

  private readonly inputReaders = new Map<string, boolean>();
  private readsInput(fn: PyFunctionSymbol): boolean {
    const home = this.graph.modules.get(fn.file);
    if (!this.inputReaders.has(fn.id)) this.inputReaders.set(fn.id, !!home && this.functionDirectlyReadsWebOrCliInput(fn, home));
    return this.inputReaders.get(fn.id)!;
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
        const d = requestName(n);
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
    const at = operation || tool ? -1 : urlGroups ? fn.params.indexOf('self') : fn.params.indexOf('info');
    if (operation || tool) { /* every parameter counts */ } else if (urlGroups ? fn.params.length < 2 : at < 0 || !imports(GRAPHQL_MODULES)) return null;
    const env = new Map<string, PyTaintState>();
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

  /** `flt.min_age` where the model declares `min_age: int`, or a field constrained by an anchored pattern. */
  private fieldSanitizer(cls: PyClassSymbol, field: string): PySanitizerTag | null {
    for (const item of cls.node.body || []) {
      if (item._type !== 'AnnAssign') continue;
      const decl = item as PyAnnAssign;
      if (getDottedName(decl.target) !== field) continue;
      if (/^(?:int|float|bool|UUID|uuid\.UUID)$/.test(getDottedName(decl.annotation as PyAstNode) || '')) return 'int_cast';
      const value = decl.value;
      if (value?._type === 'Call') {
        const pattern = extractConstString(getKeywordArg(value as PyCall, 'pattern') || getKeywordArg(value as PyCall, 'regex'));
        if (pattern && pattern.startsWith('^') && pattern.endsWith('$')) return 'strict_allowlist';
      }
    }
    return null;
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
      const ann = (fn.paramAnnotations[param] || '').toLowerCase();
      const defNode = fn.paramDefaults[param];
      const defDotted = defNode && defNode._type === 'Call' ? getDottedName((defNode as PyCall).func) || '' : '';
      const defShort = defDotted.split('.').pop() || '';

      const annName = fn.paramAnnotations[param] || '';
      const model = /^[A-Z]/.test(annName) ? resolvePythonCallable(this.graph, fn.file, annName).cls : undefined;
      // `x: Model = Depends()` builds the model from the query string.
      const classDependency = defShort === 'Depends' && model !== undefined && (defNode as PyCall).args.length === 0;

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
      const isSafeScalarType = ann === 'int' || ann === 'float' || ann === 'bool' || ann === 'uuid' || ann.endsWith('.uuid');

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
        if (model?.bases.some((b) => /Enum$/.test(b))) taint.sanitizers.add('strict_allowlist');
        taint.objectClass = model;
        if (isUpload) {
          env.set(`${param}.filename`, makeSourceTaint(`FastAPI UploadFile \`${param}.filename\``, fn.file, fn.line, lines, { isUploadFilename: true }));
        }
        env.set(param, taint);
      } else if (pathParamSet.has(param) || route.allParamsAreInput) {
        const isIntRouteParam =
          route.path.includes(`<int:${param}>`) || route.path.includes(`<uuid:${param}>`) || isSafeScalarType;
        const taint = makeSourceTaint(
          `${route.framework} route parameter \`${param}\` (${route.path})`,
          fn.file,
          fn.line,
          lines,
        );
        if (isIntRouteParam) taint.sanitizers.add('int_cast');
        if (new RegExp(`(?:<|\\{)(?:string:)?${param}(?:>|\\})`).test(route.path)) taint.sanitizers.add('path_segment');
        env.set(param, taint);
      }
    }

    return env;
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
    ctx: {
      framework: PythonFrameworkKind;
      depth: number;
      callStack: Set<string>;
      isRouteEntry: boolean;
      urlSourceVars: Map<string, string>;
      constStrings: Map<string, string>;
    },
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
    const localCtx = { ...ctx, constStrings: seededConsts };

    let returnedTaint: PyTaintState | null = null;
    const retCollector = { value: null as PyTaintState | null };

    this.analyzeStatements(fn.node.body || [], mod, fn, env, localCtx, retCollector);
    returnedTaint = retCollector.value;
    return returnedTaint;
  }

  private analyzeStatements(
    stmts: PyAstNode[],
    mod: PyModuleInfo,
    fn: PyFunctionSymbol,
    env: Map<string, PyTaintState>,
    ctx: {
      framework: PythonFrameworkKind;
      depth: number;
      callStack: Set<string>;
      isRouteEntry: boolean;
      urlSourceVars: Map<string, string>;
      constStrings: Map<string, string>;
    },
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
          const valTaint = this.evalExpr(a.value, mod, fn, env, ctx);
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
            this.assignTarget(target, valTaint, mod, env, a.lineno || fn.line);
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
            const valTaint = this.evalExpr(aa.value, mod, fn, env, ctx);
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
          this.evalExpr((stmt as unknown as { exc?: PyAstNode }).exc, mod, fn, env, ctx);
          break;
        }
        case 'Return': {
          const ret = stmt as PyReturn;
          if (ret.value) {
            const valTaint = this.evalExpr(ret.value, mod, fn, env, ctx);
            if (valTaint) {
              retCollector.value = mergeTaint(retCollector.value, valTaint);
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
          const expandedEffects: GuardEffect[] = [...guardEffects];
          for (const eff of guardEffects) {
            const origUrl = ctx.urlSourceVars.get(eff.varName);
            if (origUrl) {
              expandedEffects.push({ ...eff, varName: origUrl });
            }
          }

          const thenEnv = cloneEnv(env);
          const thenCtx = { ...ctx, constStrings: new Map(ctx.constStrings) };
          applyGuardEffects(thenEnv, expandedEffects, true);
          this.analyzeStatements(ifNode.body || [], mod, fn, thenEnv, thenCtx, retCollector);

          const elseEnv = cloneEnv(env);
          const elseCtx = { ...ctx, constStrings: new Map(ctx.constStrings) };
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
          if (iterTaint) {
            this.assignTarget(fNode.target, iterTaint, mod, env, fNode.lineno || fn.line);
          }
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
            const ctxTaint = this.evalExpr(item.context_expr, mod, fn, env, ctx);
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
          this.analyzeStatements(t.body || [], mod, fn, tryEnv, ctx, retCollector);
          if (t.orelse?.length) {
            this.analyzeStatements(t.orelse, mod, fn, tryEnv, ctx, retCollector);
          }
          let merged = tryEnv;
          for (const h of t.handlers || []) {
            const hEnv = cloneEnv(env);
            this.analyzeStatements(h.body || [], mod, fn, hEnv, ctx, retCollector);
            merged = mergeEnvs(env, merged, hEnv);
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

  private evalExpr(
    node: PyAstNode | null | undefined,
    mod: PyModuleInfo,
    fn: PyFunctionSymbol,
    env: Map<string, PyTaintState>,
    ctx: {
      framework: PythonFrameworkKind;
      depth: number;
      callStack: Set<string>;
      isRouteEntry: boolean;
      urlSourceVars: Map<string, string>;
      constStrings: Map<string, string>;
    },
  ): PyTaintState | null {
    if (!node) return null;
    const line = node.lineno || fn.line;

    // 1. Check direct framework request source expressions first
    const sourceTaint = this.detectDirectSource(node, mod, fn, line);
    if (sourceTaint) {
      this.requestSourcesSeen++;
      return sourceTaint;
    }

    switch (node._type) {
      case 'Constant':
        return null;

      case 'Name': {
        const id = (node as PyName).id;
        return env.get(id) || (mod.topLevelAssigns.has(id) ? this.moduleState.get(`${mod.file}::${id}`) ?? null : null);
      }

      case 'Attribute': {
        const dotted = getDottedName(node);
        if (dotted && env.has(dotted)) return env.get(dotted)!;
        const attrNode = node as { value: PyAstNode; attr: string };
        const baseTaint = this.evalExpr(attrNode.value, mod, fn, env, ctx);
        if (!baseTaint || baseTaint.cleanFields?.has(attrNode.attr)) return null;
        const tag = baseTaint.objectClass ? this.fieldSanitizer(baseTaint.objectClass, attrNode.attr) : null;
        if (tag) return { ...withSanitizer(baseTaint, tag), objectClass: undefined };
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
        const baseDotted = getDottedName(sub.value);
        const keyStr = extractConstString(sub.slice);
        if (baseDotted && keyStr && env.has(`${baseDotted}[${keyStr}]`)) {
          return env.get(`${baseDotted}[${keyStr}]`)!;
        }
        const baseTaint = this.evalExpr(sub.value, mod, fn, env, ctx);
        this.evalExpr(sub.slice, mod, fn, env, ctx);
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
        return this.evalExpr((node as PyAwait).value, mod, fn, env, ctx);

      case 'NamedExpr': {
        const ne = node as PyNamedExpr;
        const t = this.evalExpr(ne.value, mod, fn, env, ctx);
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
        return combined;
      }

      case 'BinOp': {
        const bo = node as PyBinOp;
        const leftT = this.evalExpr(bo.left, mod, fn, env, ctx);
        const rightT = this.evalExpr(bo.right, mod, fn, env, ctx);
        const merged = mergeTaint(leftT, rightT);
        if (merged) {
          const leftLit = this.resolveConstString(bo.left, mod, ctx.constStrings) || '';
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
        return acc && node._type === 'Tuple' ? { ...cloneTaint(acc), positions: parts } : acc;
      }

      case 'Dict': {
        const d = node as PyDict;
        let acc: PyTaintState | null = null;
        for (let i = 0; i < (d.values || []).length; i++) {
          const kNode = d.keys?.[i];
          const kT = kNode ? this.evalExpr(kNode, mod, fn, env, ctx) : null;
          const vT = this.evalExpr(d.values[i], mod, fn, env, ctx);
          const keyLit = kNode ? extractConstString(kNode) : null;
          if (kT) acc = mergeTaint(acc, kT);
          if (vT) {
            const copy = cloneTaint(vT);
            // Only mark as structured NoSQL operator dict if key is `$where` or value is itself a raw dict
            if (keyLit === '$where') copy.isStructuredDict = true;
            acc = mergeTaint(acc, copy);
          }
        }
        return acc;
      }

      case 'ListComp':
      case 'SetComp':
      case 'GeneratorExp': {
        const lc = node as PyListComp;
        const localEnv = cloneEnv(env);
        for (const gen of lc.generators || []) {
          const it = this.evalExpr(gen.iter, mod, fn, localEnv, ctx);
          if (it) this.assignTarget(gen.target, it, mod, localEnv, line);
          for (const test of gen.ifs || []) applyGuardEffects(localEnv, inspectGuardCondition(test, (n) => this.isConstantCollection(n, mod, localEnv, 0, fn)), true);
        }
        return this.evalExpr(lc.elt, mod, fn, localEnv, ctx);
      }

      case 'DictComp': {
        const dc = node as PyDictComp;
        const localEnv = cloneEnv(env);
        for (const gen of dc.generators || []) {
          const it = this.evalExpr(gen.iter, mod, fn, localEnv, ctx);
          if (it) this.assignTarget(gen.target, it, mod, localEnv, line);
          for (const test of gen.ifs || []) applyGuardEffects(localEnv, inspectGuardCondition(test, (n) => this.isConstantCollection(n, mod, localEnv, 0, fn)), true);
        }
        const key = this.evalExpr(dc.key, mod, fn, localEnv, ctx);
        const built = mergeTaint(key, this.evalExpr(dc.value, mod, fn, localEnv, ctx));
        return built && { ...cloneTaint(built), safeKeys: !key || key.sanitizers.has('strict_allowlist') };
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

  private detectDirectSource(node: PyAstNode, mod: PyModuleInfo, fn: PyFunctionSymbol, line: number): PyTaintState | null {
    const source = (label: string) => makeSourceTaint(label, mod.file, line, mod.parsed.lines);
    const read =
      node._type === 'Call'
        ? requestName((node as PyCall).func)
        : node._type === 'Attribute'
          ? requestName(node)
          : '';
    if (isRequestHandlerClass(mod, fn.className)) {
      if (/^self\.(?:path|headers|requestline)$/.test(read)) return source(`HTTP request \`${read}\``);
      if (/^self\.rfile\.(?:read|readline|readlines)$/.test(read)) return source(`HTTP request body \`${read}()\``);
    }
    if (/^self\.get_(?:(?:query_|body_)?arguments?|cookie)$/.test(read) || /^self\.request\.(?:body|uri|query|path)$/.test(read)) {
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
      const dotted = requestName(call.func);

      if (dotted === 'input') {
        return makeSourceTaint('stdin `input()`', mod.file, line, mod.parsed.lines, { certainty: 'potential' });
      }
      if (/^request\.(?:get_json|json)$/.test(dotted)) {
        return makeSourceTaint(`HTTP JSON body \`${dotted}()\``, mod.file, line, mod.parsed.lines, {
          isStructuredDict: true,
        });
      }
      // aiohttp: `await request.post()` / `await request.multipart()`
      if (/^request\.(?:post|multipart)$/.test(dotted)) {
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
      if (/^request\.(?:args|form|values|headers|cookies|GET|POST|META|COOKIES|query_params|data|match_info|query|rel_url\.query|forms|params)\.(?:get|getlist|pop)$/.test(dotted)) {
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
      const base = requestName(sub.value);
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
      const dotted = requestName(node);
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
    ctx: {
      framework: PythonFrameworkKind;
      depth: number;
      callStack: Set<string>;
      isRouteEntry: boolean;
      urlSourceVars: Map<string, string>;
      constStrings: Map<string, string>;
    },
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
    const argTaints: (PyTaintState | null)[] = (call.args || []).map((a) =>
      this.evalExpr(a, mod, fn, env, ctx),
    );
    const kwTaints = new Map<string, PyTaintState | null>();
    for (const kw of call.keywords || []) {
      const kt = this.evalExpr(kw.value, mod, fn, env, ctx);
      kwTaints.set(kw.arg || '**', kt);
    }

    // Evaluate receiver taint if method call (e.g. `template.format(tainted)` or `base_path / user_input`)
    let receiverTaint: PyTaintState | null = null;
    if (call.func._type === 'Attribute') {
      receiverTaint = this.evalExpr((call.func as { value: PyAstNode }).value, mod, fn, env, ctx);
    }

    if (/^(?:append|extend|insert|write|update)$/.test(shortName) && call.func._type === 'Attribute') {
      const container = getDottedName((call.func as { value: PyAstNode }).value);
      const added = argTaints[argTaints.length - 1];
      if (container && added) env.set(container, mergeTaint(env.get(container) ?? null, added)!);
    }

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
    // Numeric/UUID casts
    if (rawDotted === 'int' || rawDotted === 'float' || rawDotted === 'bool' || resolvedDotted === 'uuid.UUID' || shortName === 'UUID') {
      return argTaints[0] ? withSanitizer(argTaints[0], 'int_cast') : null;
    }
    // `str(x)` coerces dict -> scalar (safe for NoSQL operator injection, preserves taint for SQL/CMDI)
    if (rawDotted === 'str') {
      if (!argTaints[0]) return null;
      const copy = withSanitizer(argTaints[0], 'scalar_coerced');
      copy.isStructuredDict = false;
      return copy;
    }
    if (resolvedDotted === 're.sub' && argTaints[2]) {
      return cleanedBy(this.resolveConstString(call.args[0], mod, ctx.constStrings) ?? '', extractConstString(call.args[1])).reduce(withSanitizer, argTaints[2]);
    }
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
        if (shortName === 'apply_async') {
          const list = (call.args[0] ?? getKeywordArg(call, 'args')) as PyListOrTuple | undefined;
          argTaints.splice(0, argTaints.length, ...(list?.elts ?? []).map((e) => this.evalExpr(e, mod, fn, env, ctx)));
          kwTaints.clear();
        }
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
    const projectFn =
      queued ??
      (rawDotted ? resolvePythonCallable(this.graph, mod.file, rawDotted, fn.className).fn : undefined) ??
      this.resolveTypedMethod(call, mod, fn);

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
      let acc = receiverTaint;
      for (const a of argTaints) acc = mergeTaint(acc, a);
      for (const k of kwTaints.values()) acc = mergeTaint(acc, k);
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

    const resolved = rawDotted ? resolvePythonCallable(this.graph, mod.file, rawDotted, fn.className) : {};
    const found = projectFn;
    // `self.params()` passes nothing in, yet hands request data back.
    const readsRequest = !!found && this.readsInput(found);
    if (!found && resolved.cls) {
      let built: PyTaintState | null = null;
      for (const t of [...argTaints, ...kwTaints.values()]) built = mergeTaint(built, t);
      const cleanFields = new Set([...kwTaints].filter(([name, t]) => name !== '**' && !t).map(([name]) => name));
      return built ? { ...cloneTaint(built), objectClass: resolved.cls, cleanFields: call.args.length || !cleanFields.size ? undefined : cleanFields } : null;
    }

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
    const readsShared = !!found && this.moduleState.size > 0 && this.mentions(found, this.moduleState);
    if (found && (anyArgTainted || receiverTaint || readsRequest || closure || readsShared)) {
        const callee = found;
        if (ctx.depth >= MAX_CALL_DEPTH) {
          this.flowsSkippedDueToBudgets++;
          this.budgetExhaustionReasons.add(
            `Python inter-procedural call depth cap (${MAX_CALL_DEPTH}) reached at ${callee.qualifiedName}.`,
          );
          return argTaints.find((t) => t !== null) || receiverTaint;
        }
        if (ctx.callStack.has(callee.id)) {
          return null;
        }
        if (callee.file !== mod.file) {
          if (this.crossFileFlowsFollowed >= MAX_CROSS_FILE_FLOWS) {
            this.flowsSkippedDueToBudgets++;
            this.budgetExhaustionReasons.add(
              `Python cross-file flow budget (${MAX_CROSS_FILE_FLOWS}) reached.`,
            );
            return null;
          }
          this.crossFileFlowsFollowed++;
        }

        const calleeEnv = closure ? cloneEnv(env) : new Map<string, PyTaintState>();
        const paramList = callee.params;
        if (closure) for (const p of paramList) calleeEnv.delete(p);
        const startIdx =
          paramList.length > 0 && (paramList[0] === 'self' || paramList[0] === 'cls') ? 1 : 0;

        if (receiverTaint?.objectClass) {
          walkPyAst(callee.node, (n) => {
            const d = n._type === 'Attribute' ? getDottedName(n) || '' : '';
            if (/^self\.\w+$/.test(d)) calleeEnv.set(d, cloneTaint(receiverTaint!));
          });
        }

        for (let i = 0; i < argTaints.length; i++) {
          const pName = paramList[startIdx + i];
          const t = argTaints[i];
          if (pName && t) {
            calleeEnv.set(
              pName,
              cloneTaint(t, {
                role: 'propagator',
                label: `Passed as \`${pName}\` to \`${callee.qualifiedName}\``,
                file: mod.file,
                line,
                snippet: getPySnippet(mod.parsed.lines, line),
              }),
            );
          }
        }
        for (const [kwName, t] of kwTaints.entries()) {
          if (t) {
            const rest = callee.node.args?.kwarg?.arg;
            calleeEnv.set(
              rest && !paramList.includes(kwName) ? rest : kwName,
              cloneTaint(t, {
                role: 'propagator',
                label: `Passed as keyword \`${kwName}\` to \`${callee.qualifiedName}\``,
                file: mod.file,
                line,
                snippet: getPySnippet(mod.parsed.lines, line),
              }),
            );
          }
        }

        const nextStack = new Set(ctx.callStack);
        nextStack.add(callee.id);
        const ret = this.analyzeFunctionBody(callee, calleeEnv, {
          framework: ctx.framework,
          depth: ctx.depth + 1,
          callStack: nextStack,
          isRouteEntry: false,
          urlSourceVars: new Map(),
          constStrings: new Map(),
        });
        return ret;
    }

    return null;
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
        : argTaints[2];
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

        // Inspect if `subprocess.*` passes an explicit list with fixed non-shell binary and shell=False/omitted
        if (isSubprocess && !shellTrue && cmdNode) {
          if (cmdNode._type === 'List' || cmdNode._type === 'Tuple') {
            const elts = (cmdNode as PyListOrTuple).elts || [];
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
            cweId: 'CWE-434',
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
        const looksHtml =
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
    const built = htmlRoute || text(first) || (valNode._type === 'Name' && this.assignedValue(fn, (valNode as PyName).id, text));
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
