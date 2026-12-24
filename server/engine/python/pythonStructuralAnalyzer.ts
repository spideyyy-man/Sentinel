/**
 * Python rules that need no request data flow: hard-coded secrets, weak randomness and cryptography,
 * disabled verification, SQL text built by string formatting, and information exposure.
 *
 * Each rule requires the surrounding context that makes the pattern a risk (a secret-like name, a quoted
 * SQL placeholder, a broad `except`), so that ordinary use of the same APIs stays quiet.
 */

import type { Confidence, Severity, VerificationStatus } from '../../../shared/types';
import { buildCodeEvidence } from '../evidenceHelper';
import type { RawDetection } from '../layer1ConfigSecrets';
import { getRulePerspectives } from '../threatMappingRegistry';
import {
  extractConstBool,
  extractConstString,
  extractTargetIdentifiers,
  getDottedName,
  getKeywordArg,
  walkPyAst,
  type PyArg,
  type PyAssign,
  type PyAstNode,
  type PyBinOp,
  type PyCall,
  type PyDict,
  type PyJoinedStr,
} from './pythonAstParser';
import { resolvePythonCallable, type PyFunctionSymbol, type PyModuleInfo, type PythonProjectGraph } from './pythonModuleGraph';

const TEST_FILE = /(?:^|\/)(?:tests?|specs?|fixtures|migrations)\/|(?:^|\/)(?:test_[^/]+|conftest)\.py$|_test\.py$/;
const SECRET_NAME = /(?:secret|secret_?key|passwd|password|pwd|api_?key|private_?key|(?:auth|access|api|bearer)_?token)$/i;
const PLACEHOLDER = /^(?:x+|\*+|\.+|change_?me$|your[_-]|<|\{|\$|%|example|placeholder|dummy|none$|null$|string$|str$|required$|optional$|hidden$|redacted)/i;
const SECURITY_CONTEXT = /token|session|sess_?id|passw|pwd|secret|otp|nonce|salt|api_?key|reset|csrf|auth|captcha|verif|pin_?code|cookie/i;
const PASSWORD_CONTEXT = /passw|pwd|passphrase/i;
const BROAD_EXCEPTIONS = /^(?:|Exception|BaseException)$|(?:Database|Operational|Programming|Integrity|SQLAlchemy)Error$|^(?:sqlite3|psycopg2|pymysql)\.Error$/;

interface Rule {
  ruleId: string;
  family: string;
  title: string;
  category: string;
  cwe: string;
  severity: Severity;
  confidence: Confidence;
  status: VerificationStatus;
  fix: string;
}

function rule(
  ruleId: string,
  family: string,
  title: string,
  category: string,
  cwe: string,
  severity: Severity,
  fix: string,
  status: VerificationStatus = 'Strong Evidence',
): Rule {
  return { ruleId, family, title, category, cwe, severity, confidence: status === 'Needs Review' ? 'Medium' : 'High', status, fix };
}

const SECRET = rule('PY-HARDCODED-SECRET', 'py-hardcoded-secret', 'Hard-coded secret in Python source', 'Exposed Credentials & Secrets', 'CWE-798', 'High', 'Load the value from the environment or a secret manager, and rotate the committed one.');
const RANDOM = rule('PY-INSECURE-RANDOM', 'weak-random', 'Predictable random value used for a security purpose', 'Weak Randomness', 'CWE-330', 'Medium', 'Use the secrets module (secrets.token_urlsafe, secrets.choice).');
const HASH = rule('PY-WEAK-HASH', 'weak-hash', 'Password hashed with a fast, broken digest', 'Weak Cryptography', 'CWE-327', 'High', 'Use hashlib.scrypt, bcrypt or argon2 for passwords.');
const CIPHER = rule('PY-WEAK-HASH', 'weak-cipher', 'Broken cipher or ECB mode', 'Weak Cryptography', 'CWE-327', 'High', 'Use an authenticated cipher such as AES-GCM or Fernet.');
const TLS = rule('PY-TLS-DISABLED', 'tls-disabled', 'TLS certificate verification disabled', 'Insecure Transport', 'CWE-295', 'High', 'Keep certificate verification enabled.');
const JWT = rule('PY-JWT-UNVERIFIED', 'jwt-unverified', 'JWT accepted without signature verification', 'Broken Authentication', 'CWE-347', 'Critical', 'Verify with a key and a fixed algorithm list that excludes "none".');
const COOKIE = rule('PY-INSECURE-CONFIG', 'py-cookie-flags', 'Session cookie set without HttpOnly', 'Insecure Cookie Configuration', 'CWE-1004', 'Low', 'Pass httponly=True, secure=True and samesite="Lax".');
const SQL = rule('PY-SQL-INJECTION', 'sql-injection', 'SQL statement built by string formatting', 'SQL Injection', 'CWE-89', 'High', 'Pass values as query parameters instead of formatting them into the SQL text.', 'Needs Review');
const TRACE = rule('PY-INFO-EXPOSURE', 'info-exposure', 'Error details returned to the client', 'Information Exposure', 'CWE-209', 'Low', 'Log the exception server-side and return a generic message.', 'Needs Review');
const ENVIRON = rule('PY-INFO-EXPOSURE', 'info-exposure-env', 'Process environment returned to the client', 'Information Exposure', 'CWE-200', 'High', 'Never serialize os.environ into a response.');

const LOGGED_SECRET = rule('PY-SECRET-LOGGING', 'secret-logging', 'Credential or secret written to logs', 'Sensitive Data in Logs', 'CWE-532', 'Medium', 'Log an identifier or a redacted value, never the credential itself.', 'Needs Review');
const UNSAFE_EXTRACT = rule('PY-PATH-TRAVERSAL', 'path-traversal', 'Archive members written outside the destination', 'Path Traversal', 'CWE-22', 'High', 'Use tarfile extractall(filter="data"), or check that each resolved member path stays inside the destination.');
const PICKLE_CONFIG = rule('PY-UNSAFE-DESER', 'unsafe-deserialization', 'Task queue accepts pickle messages', 'Unsafe Deserialization', 'CWE-502', 'High', 'Accept only JSON content.');
const PICKLE_REMOTE = rule('PY-UNSAFE-DESER', 'unsafe-deserialization', 'Network response deserialized with pickle', 'Unsafe Deserialization', 'CWE-502', 'Critical', 'Exchange JSON, or verify a signature before loading.');
const SHELL = rule('PY-CMD-INJECTION', 'command-injection', 'Shell command built from a function argument', 'Command Injection', 'CWE-78', 'High', 'Pass an argument list without shell=True.', 'Needs Review');
const JWT_CLAIMS = rule('PY-JWT-UNVERIFIED', 'jwt-unverified', 'JWT claims read without verification', 'Broken Authentication', 'CWE-347', 'High', 'Use jwt.decode with a key and a fixed algorithm list.', 'Needs Review');
const MKTEMP = rule('PY-INSECURE-TEMP', 'insecure-temp', 'Race-prone temporary file name', 'Insecure Temporary File', 'CWE-377', 'Medium', 'Use tempfile.NamedTemporaryFile or tempfile.mkstemp.');
const MASS_ASSIGN = rule('PY-MASS-ASSIGNMENT', 'mass-assignment', 'Every model field is writable from request data', 'Mass Assignment', 'CWE-915', 'Medium', 'List the writable fields explicitly.', 'Needs Review');
const OPEN_ACCESS = rule('PY-BROKEN-ACCESS', 'broken-access', 'Records can be changed without authentication', 'Broken Access Control', 'CWE-862', 'High', 'Require an authenticated, authorised user.', 'Needs Review');
const UNSCOPED = rule('PY-IDOR-BOLA', 'idor-bola', 'Record fetched by client-supplied id without an owner check', 'Broken Object Level Authorization', 'CWE-639', 'High', 'Filter the lookup by the current user, or check permission on the result.', 'Needs Review');

type Emit = (r: Rule, line: number) => void;

/** Last segment of a name, attribute or string subscript: `app.config["SECRET_KEY"]` -> `SECRET_KEY`. */
function targetName(node: PyAstNode): string {
  if (node._type === 'Subscript') return extractConstString((node as unknown as { slice: PyAstNode }).slice) || '';
  return (getDottedName(node) || '').split('.').pop() || '';
}

function literalSecret(value: PyAstNode | null | undefined, name: string): boolean {
  if (!value || value._type !== 'Constant') return false;
  const raw = (value as unknown as { value: unknown }).value;
  const text = typeof raw === 'string' ? raw : (raw as { __bytes__?: boolean; value?: string } | null)?.__bytes__ ? (raw as { value: string }).value : null;
  if (!text || text.length < 3 || /\s|^\/|^https?:/i.test(text) || PLACEHOLDER.test(text)) return false;
  const flat = (s: string) => s.toLowerCase().replace(/[_-]/g, '');
  // `PASSWORD_FIELD = "password"` and `"pwd": "pwd"` name a field, they do not hold a credential.
  return !flat(text).includes(flat(name)) && !flat(name).includes(flat(text));
}

function contains(node: PyAstNode | null | undefined, test: (n: PyAstNode) => boolean): boolean {
  let found = false;
  walkPyAst(node, (n) => {
    if (!found && test(n)) found = true;
    return !found;
  });
  return found;
}

/** `from random import choice` -> `choice` resolves to `random.choice`. */
function resolve(mod: PyModuleInfo, dotted: string): string {
  const [head, ...rest] = dotted.split('.');
  const imp = mod.imports.get(head);
  if (!imp || (!imp.importedName && imp.rawModule.startsWith(`${head}.`))) return dotted;
  const base = imp.importedName ? (imp.rawModule ? `${imp.rawModule}.${imp.importedName}` : imp.importedName) : imp.rawModule;
  return [base, ...rest].join('.');
}

/** True when a formatted value sits where SQL expects data (inside quotes or after a comparison). */
function formatsSqlData(node: PyAstNode, numeric: Set<string> = new Set()): boolean {
  const literals: string[] = [];
  let dynamic = 0;
  const isSafeValue = (v: PyAstNode): boolean => {
    if (v._type === 'Constant') return true;
    if (v._type === 'Name' && numeric.has(getDottedName(v)!)) return true;
    const d = getDottedName(v);
    if (d && /^[A-Z0-9_]+$/.test(d.split('.').pop() || '')) return true;
    if (v._type === 'Call') {
      const fn = getDottedName((v as PyCall).func) || '';
      return /^(?:int|float|len)$/.test(fn) || /\.join$/.test(fn) || (v as PyCall).func._type === 'Attribute' && (v as unknown as { func: { attr: string } }).func.attr === 'join';
    }
    return false;
  };
  let template = '';
  const value = (v: PyAstNode) => {
    if (!isSafeValue(v)) dynamic++;
    template += '\u0000';
  };
  const visit = (n: PyAstNode): void => {
    const literal = extractConstString(n);
    if (literal !== null) {
      literals.push(literal);
      template += literal;
    } else if (n._type === 'JoinedStr') {
      for (const part of (n as PyJoinedStr).values) {
        if (part._type === 'FormattedValue') value((part as unknown as { value: PyAstNode }).value);
        else visit(part);
      }
    } else if (n._type === 'BinOp' && (n as PyBinOp).op === 'Add') {
      visit((n as PyBinOp).left);
      visit((n as PyBinOp).right);
    } else if (n._type === 'BinOp' && (n as PyBinOp).op === 'Mod') {
      const right = (n as PyBinOp).right;
      const args = right._type === 'Tuple' ? (right as unknown as { elts: PyAstNode[] }).elts : [right];
      visit((n as PyBinOp).left);
      const format = extractConstString((n as PyBinOp).left);
      if (args.some((a) => !isSafeValue(a)) && !(format && /^(?:[^%]|%%|%[-+ #0-9.]*[dif])*$/.test(format))) dynamic++;
      template = template.replace(/%(?:\([^)]*\))?[sdr]/g, '\u0000');
    } else if (n._type === 'Call' && (n as PyCall).func._type === 'Attribute' && (n as unknown as { func: { attr: string } }).func.attr === 'format') {
      visit((n as unknown as { func: { value: PyAstNode } }).func.value);
      const call = n as PyCall;
      if ([...call.args, ...call.keywords.map((k) => k.value)].some((a) => !isSafeValue(a))) dynamic++;
      template = template.replace(/\{[^{}]*\}/g, '\u0000');
    } else {
      value(n);
    }
  };
  visit(node);
  return (
    dynamic > 0 &&
    /\b(?:select|insert|update|delete)\b/i.test(literals.join(' ')) &&
    /(?:['"]%*|=\s*|<\s*|>\s*|\blike\s+|\bvalues\s*\(\s*|,\s*)\u0000/i.test(template)
  );
}

function checkModule(mod: PyModuleInfo, emit: Emit): void {
  const ast = mod.parsed.ast!;
  const isLiteralName = (name: string) => SECRET_NAME.test(name);

  const visitScope = (scope: PyAstNode, scopeName: string) => {
    const builtSql = new Set<string>();
    const params = (scope as unknown as { args?: { args?: PyArg[]; kwonlyargs?: PyArg[] } }).args;
    const numeric = new Set(
      [...(params?.args || []), ...(params?.kwonlyargs || [])]
        .filter((a) => /^(?:int|float|bool)$/.test(getDottedName(a.annotation) || ''))
        .map((a) => a.arg),
    );
    walkPyAst(scope, (node) => {
      if (node !== scope && (node._type === 'FunctionDef' || node._type === 'AsyncFunctionDef')) {
        visitScope(node, (node as unknown as { name: string }).name);
        return false;
      }
      const line = node.lineno || 1;

      if (node._type === 'Assign' || node._type === 'AnnAssign') {
        const assign = node as unknown as PyAssign & { target?: PyAstNode };
        const targets = assign.targets || (assign.target ? [assign.target] : []);
        if (!assign.value) return;
        for (const t of targets) {
          const name = targetName(t);
          if (isLiteralName(name) && literalSecret(assign.value, name)) emit(SECRET, line);
          if (formatsSqlData(assign.value, numeric)) for (const n of extractTargetIdentifiers(t)) builtSql.add(n);
          if (SECURITY_CONTEXT.test(name) && usesWeakRandom(mod, assign.value)) emit(RANDOM, line);
        }
      } else if (node._type === 'Return') {
        const value = (node as unknown as { value?: PyAstNode }).value;
        if (value && SECURITY_CONTEXT.test(scopeName) && usesWeakRandom(mod, value)) emit(RANDOM, line);
      } else if (node._type === 'Dict') {
        const dict = node as PyDict;
        dict.keys.forEach((k, i) => {
          const key = k ? extractConstString(k) : null;
          if (!key) return;
          if (isLiteralName(key) && literalSecret(dict.values[i], key)) emit(SECRET, dict.values[i].lineno || line);
          if (SECURITY_CONTEXT.test(key) && usesWeakRandom(mod, dict.values[i])) emit(RANDOM, dict.values[i].lineno || line);
        });
      } else if (node._type === 'Attribute') {
        if (/(?:^|\.)MODE_ECB$/.test(getDottedName(node) || '')) emit(CIPHER, line);
        if (resolve(mod, getDottedName(node) || '') === 'ssl.CERT_NONE') emit(TLS, line);
      } else if (node._type === 'Call') {
        checkCall(mod, node as PyCall, scopeName, builtSql, numeric, emit);
      }
      return;
    });
  };
  visitScope(ast, '');
}

function usesWeakRandom(mod: PyModuleInfo, node: PyAstNode): boolean {
  return contains(node, (n) => {
    if (n._type !== 'Call') return false;
    const d = resolve(mod, getDottedName((n as PyCall).func) || '');
    return /^random\.(?:random|randint|randrange|choice|choices|sample|getrandbits|uniform)$/.test(d) || d === 'uuid.uuid1';
  });
}

function checkCall(mod: PyModuleInfo, call: PyCall, scopeName: string, builtSql: Set<string>, numeric: Set<string>, emit: Emit): void {
  const line = call.lineno || 1;
  const raw = getDottedName(call.func) || '';
  const d = resolve(mod, raw);
  const attr = call.func._type === 'Attribute' ? (call.func as unknown as { attr: string }).attr : raw.split('.').pop() || '';

  for (const kw of call.keywords) {
    if (kw.arg && SECRET_NAME.test(kw.arg) && literalSecret(kw.value, kw.arg)) emit(SECRET, kw.value.lineno || line);
  }
  const literalKeyArg =
    /(?:^|\.)Fernet$/.test(d) ? call.args[0] : d === 'jwt.encode' || d === 'jwt.decode' ? call.args[1] : undefined;
  if (literalKeyArg && literalSecret(literalKeyArg, 'key')) emit(SECRET, line);

  if (/^hashlib\.(?:md5|sha1)$/.test(d) || (d === 'hashlib.new' && /^(?:md5|sha1)$/i.test(extractConstString(call.args[0]) || ''))) {
    const passwordData = call.args.some((a) => contains(a, (n) => PASSWORD_CONTEXT.test(getDottedName(n) || extractConstString(n) || '')));
    if (passwordData || PASSWORD_CONTEXT.test(scopeName)) emit(HASH, line);
  }
  if (/(?:^|\.)(?:Crypto\.Cipher|Cryptodome\.Cipher)\.(?:DES|DES3|ARC2|ARC4|Blowfish|XOR)\.new$/.test(d) || /(?:algorithms\.(?:TripleDES|ARC4|Blowfish|IDEA)|modes\.ECB)$/.test(d)) {
    emit(CIPHER, line);
  }
  if (/^(?:requests|httpx)\./.test(d) && extractConstBool(getKeywordArg(call, 'verify')) === false) emit(TLS, line);
  if (d === 'ssl._create_unverified_context') emit(TLS, line);

  if (d === 'jwt.decode') {
    const options = getKeywordArg(call, 'options');
    const unsigned =
      options?._type === 'Dict' &&
      (options as PyDict).keys.some((k, i) => extractConstString(k) === 'verify_signature' && extractConstBool((options as PyDict).values[i]) === false);
    const algorithms = getKeywordArg(call, 'algorithms');
    const allowsNone = contains(algorithms, (n) => /^none$/i.test(extractConstString(n) || ''));
    if (unsigned || allowsNone || extractConstBool(getKeywordArg(call, 'verify')) === false) emit(JWT, line);
  }
  if (attr === 'set_cookie' && /sess|token|auth|sid|jwt/i.test(extractConstString(call.args[0]) || '') && extractConstBool(getKeywordArg(call, 'httponly')) !== true) {
    emit(COOKIE, line);
  }
  if (/^(?:execute|executemany|executescript)$/.test(attr) && call.args[0]) {
    const query = call.args[0];
    const text = query._type === 'Call' && /(?:^|\.)text$/.test(getDottedName((query as PyCall).func) || '') ? (query as PyCall).args[0] : query;
    if (text && (formatsSqlData(text, numeric) || (text._type === 'Name' && builtSql.has(getDottedName(text) || '')))) emit(SQL, line);
  }
}

/** Exception text or the environment reaching a response, in functions that answer requests. */
function checkExposure(mod: PyModuleInfo, emit: Emit): void {
  for (const fn of mod.allFunctions) {
    const isHandler = contains(fn.node, (n) => getDottedName(n) === 'self.wfile') || fn.node.decorator_list?.some((dec) => {
      const name = getDottedName(dec._type === 'Call' ? (dec as PyCall).func : dec) || '';
      return /\.(?:route|get|post|put|patch|delete|api_route|errorhandler|exception_handler)$/.test(name) || /(?:^|\.)api_view$/.test(name);
    });
    if (!isHandler) continue;

    const errorNames = new Set<string>();
    walkPyAst(fn.node, (n) => {
      if (n._type !== 'ExceptHandler') return;
      const handler = n as unknown as { type?: PyAstNode | null; name?: string | null };
      if (handler.name && BROAD_EXCEPTIONS.test(getDottedName(handler.type) || '')) errorNames.add(handler.name);
    });

    const tainted = new Set<string>();
    const leaks = (node: PyAstNode): boolean =>
      contains(node, (n) => {
        if (n._type === 'Name') return tainted.has((n as unknown as { id: string }).id);
        if (n._type === 'FormattedValue') return errorNames.has(getDottedName((n as unknown as { value: PyAstNode }).value) || '');
        if (n._type !== 'Call') return false;
        const call = n as PyCall;
        const d = resolve(mod, getDottedName(call.func) || '');
        return d === 'traceback.format_exc' || ((d === 'str' || d === 'repr') && errorNames.has(getDottedName(call.args[0]) || ''));
      });
    const bareEnviron = (node: PyAstNode): boolean => {
      let found = false;
      walkPyAst(node, (n, parent) => {
        // `os.environ["X"]` and `os.environ.get("X")` read one value; only the whole mapping is a dump.
        if (resolve(mod, getDottedName(n) || '') === 'os.environ' && parent?._type !== 'Subscript' && parent?._type !== 'Attribute') found = true;
        return !found;
      });
      return found;
    };
    const respond = (value: PyAstNode, line: number) => {
      if (leaks(value)) emit(TRACE, line);
      if (bareEnviron(value)) emit(ENVIRON, line);
    };

    walkPyAst(fn.node, (n) => {
      const line = n.lineno || fn.line;
      if (n._type === 'Assign' || n._type === 'AugAssign') {
        const a = n as unknown as { targets?: PyAstNode[]; target?: PyAstNode; value: PyAstNode };
        if (leaks(a.value)) for (const t of a.targets || [a.target!]) for (const name of extractTargetIdentifiers(t)) tainted.add(name);
      } else if (n._type === 'Return') {
        const value = (n as unknown as { value?: PyAstNode }).value;
        if (value) respond(value, line);
      } else if (n._type === 'Call' && getDottedName((n as PyCall).func) === 'self.wfile.write') {
        for (const arg of (n as PyCall).args) respond(arg, line);
      }
    });
  }
}

export function runPythonStructuralAnalysis(graph: PythonProjectGraph, alreadyFound: RawDetection[]): RawDetection[] {
  // A traced flow is stronger evidence than the pattern at the same line.
  const seen = new Set(alreadyFound.map((d) => `${d.file}::${d.vulnFamily}::${d.line}`));
  const detections: RawDetection[] = [];

  for (const mod of graph.modules.values()) {
    if (!mod.parsed.ok || !mod.parsed.ast || TEST_FILE.test(mod.file.toLowerCase())) continue;
    const content = mod.parsed.content;
    const file = { path: mod.file, content, size: Buffer.byteLength(content, 'utf8') };
    const emit: Emit = (r, line) => {
      const key = `${mod.file}::${r.family}::${line}`;
      if (seen.has(key)) return;
      seen.add(key);
      const why = `${r.title} at ${mod.file}:${line}.`;
      detections.push({
        ruleId: r.ruleId,
        vulnFamily: r.family,
        sinkKey: `${r.family}@${line}`,
        title: r.title,
        description: why,
        vulnerabilityCategory: r.category,
        cweId: r.cwe,
        owaspCategory: 'A05:2021 - Security Misconfiguration',
        severity: r.severity,
        confidence: r.confidence,
        verificationStatus: r.status,
        verificationRationale: `Python AST pattern match: ${why}`,
        engine: 'Python AST Security Engine',
        file: mod.file,
        line,
        evidence: buildCodeEvidence(file, line, 'Python AST Security Engine'),
        perspectives: getRulePerspectives(r.ruleId),
        userFriendlyExplanation: why,
        technicalExplanation: why,
        attackScenario: `An attacker takes advantage of this weakness: ${r.title.toLowerCase()}.`,
        potentialImpact: `${r.category} (${r.cwe}).`,
        recommendedRemediation: r.fix,
        verificationMethod: 'Python 3 AST static inspection (no data-flow trace)',
        references: [{ standard: 'CWE', id: r.cwe, label: `${r.cwe}: ${r.category}` }],
        affectedComponents: [mod.file],
        language: 'python',
      });
    };
    checkModule(mod, emit);
    checkExposure(mod, emit);
    checkFunctions(graph, mod, emit, (from, to) =>
      alreadyFound.some((d) => d.file === mod.file && d.vulnFamily === 'idor-bola' && d.line >= from && d.line <= to),
    );
    checkClassesAndCalls(graph, mod, emit);
    checkAnonymousRoutes(graph, mod, emit, (from, to) => alreadyFound.some((d) => d.file === mod.file && d.cweId !== 'CWE-532' && d.vulnFamily === 'idor-bola' && d.line >= from && d.line <= to));
  }
  return detections;
}

// ── Secrets in logs ─────────────────────────────────────────────────────────

const LOGGED_NAME = /(?:^|_)(?:password|passwd|pwd|secret|secret_?key|api_?key|private_?key|token|authorization|session_?(?:id|key)|credentials?|cookies?)$/i;
const NOT_A_SECRET = /^(?:has|is|num|len|next|page|csrf)_/i;
const LOG_METHOD = /^(?:debug|info|warning|warn|error|exception|critical|log)$/;
/** Calls that hand their argument through unchanged; anything else (len, bool, mask, hash) is assumed to reduce it. */
const PASSTHROUGH = /^(?:str|repr|dict|list|format|dumps|json|model_dump|model_dump_json|strip|lower|upper|encode|decode|join)$/;
const WHOLE_REQUEST = /^(?:self\.)?(?:request\.(?:headers|data|POST|form|json|cookies|META|COOKIES)|self\.headers)$/;

const secretName = (name: string) => LOGGED_NAME.test(name) && !NOT_A_SECRET.test(name);

interface LogScope {
  graph: PythonProjectGraph;
  mod: PyModuleInfo;
  /** Local names holding a secret, or an object whose class declares one. */
  tainted: Set<string>;
}

function leaksSecret(node: PyAstNode | null | undefined, scope: LogScope, depth = 0): boolean {
  if (!node || depth > 8) return false;
  const next = (n: PyAstNode | null | undefined) => leaksSecret(n, scope, depth + 1);
  const any = (nodes: (PyAstNode | null | undefined)[]) => nodes.some(next);
  const part = node as unknown as Record<string, PyAstNode & PyAstNode[]>;
  switch (node._type) {
    case 'Name': {
      const id = getDottedName(node)!;
      return secretName(id) || scope.tainted.has(id);
    }
    case 'Attribute':
      return WHOLE_REQUEST.test(getDottedName(node) || '') || secretName((node as unknown as { attr: string }).attr);
    case 'Subscript': {
      // `value[:2]` is a truncation, the usual way to mask.
      if (part.slice._type === 'Slice') return false;
      const key = extractConstString(part.slice);
      return key !== null ? secretName(key.replace(/-/g, '_')) : next(part.value);
    }
    case 'JoinedStr':
      return any((node as PyJoinedStr).values);
    case 'FormattedValue':
      return next(part.value);
    case 'BinOp':
      return any([(node as PyBinOp).left, (node as PyBinOp).right]);
    case 'IfExp':
      return any([part.body, part.orelse]);
    case 'Tuple':
    case 'List':
      return any(part.elts as unknown as PyAstNode[]);
    case 'Dict': {
      const dict = node as PyDict;
      return dict.values.some((v, i) => {
        const key = dict.keys[i] ? extractConstString(dict.keys[i]!) : null;
        return (key !== null && secretName(key) && v._type !== 'Constant') || next(v);
      });
    }
    case 'Call': {
      const call = node as PyCall;
      const raw = getDottedName(call.func) || '';
      const short = call.func._type === 'Attribute' ? (call.func as unknown as { attr: string }).attr : raw;
      const receiver = call.func._type === 'Attribute' ? (call.func as unknown as { value: PyAstNode }).value : null;
      if (short === 'get') {
        const key = extractConstString(call.args[0]);
        return key !== null && secretName(key.replace(/-/g, '_'));
      }
      if (PASSTHROUGH.test(short)) return any([receiver, ...call.args, ...call.keywords.map((k) => k.value)]);
      // A local helper leaks when it returns its argument untouched.
      const helper = resolvePythonCallable(scope.graph, scope.mod.file, raw).fn;
      if (!helper) return false;
      const passed = new Set(helper.params.filter((_, i) => next(call.args[i])));
      return (
        passed.size > 0 &&
        contains(helper.node, (n) => n._type === 'Return' && leaksSecret((n as unknown as { value?: PyAstNode }).value, { ...scope, tainted: passed }, depth + 1))
      );
    }
    default:
      return false;
  }
}

function classDeclaresSecret(graph: PythonProjectGraph, mod: PyModuleInfo, typeName: string): boolean {
  const cls = resolvePythonCallable(graph, mod.file, typeName).cls;
  return !!cls?.node.body.some((item) => item._type === 'AnnAssign' && secretName(getDottedName((item as unknown as { target: PyAstNode }).target) || ''));
}

// ── Function- and class-level rules ─────────────────────────────────────────

const USER_REFERENCE = /(?:^|[._])(?:user|current_user|owner|permissions?|authorize|can_\w+)(?:$|[._(])|_id_of_user/i;

const decoratorNames = (fn: PyFunctionSymbol) => fn.decorators.map((d) => d.rawName);

/** True when the project's model class is known and has no link to a user, i.e. records are not per-user. */
function isSharedModel(graph: PythonProjectGraph, mod: PyModuleInfo, name: string): boolean {
  const cls = resolvePythonCallable(graph, mod.file, name).cls;
  return !!cls && !contains(cls.node, (n) => /AUTH_USER_MODEL$|^User$|(?:^|_)(?:owner|user)(?:_id)?$/.test(getDottedName(n) || ''));
}

function isAllowAny(node: PyAstNode | null | undefined): boolean {
  return contains(node, (n) => getDottedName(n)?.split('.').pop() === 'AllowAny');
}

function checkFunctions(graph: PythonProjectGraph, mod: PyModuleInfo, emit: Emit, ownershipReported: (from: number, to: number) => boolean): void {
  for (const fn of mod.allFunctions) {
    const scope: LogScope = { graph, mod, tainted: new Set() };
    for (const [param, type] of Object.entries(fn.paramAnnotations)) if (classDeclaresSecret(graph, mod, type)) scope.tainted.add(param);

    const isTask = decoratorNames(fn).some((d) => /^(?:shared_task|task)$/.test(d));
    const fetched = new Set<string>();
    const members = new Set<string>();
    const joined = new Map<string, number>();
    const assigned = new Map<string, PyAstNode>();
    const usesTar = Array.from(mod.imports.values()).some((i) => i.rawModule === 'tarfile');
    const cls = fn.className ? mod.classes.get(fn.className) : undefined;
    const loginRequired =
      decoratorNames(fn).includes('login_required') || !!cls?.bases.some((b) => /LoginRequiredMixin$/.test(b));
    const unscoped = loginRequired && !contains(fn.node, (n) => USER_REFERENCE.test(getDottedName(n) || ''));
    const openView = fn.decorators.some((d) => d.rawName === 'permission_classes' && isAllowAny(d.callNode));
    const isArgument = (n: PyAstNode | null | undefined) => contains(n, (x) => x._type === 'Name' && fn.params.includes(getDottedName(x)!) && getDottedName(x) !== 'self');

    walkPyAst(fn.node, (node) => {
      if (node !== fn.node && (node._type === 'FunctionDef' || node._type === 'AsyncFunctionDef')) return false;
      const line = node.lineno || fn.line;
      if (node._type === 'Assign') {
        const assign = node as unknown as PyAssign;
        const value = assign.value;
        const source = value._type === 'Attribute' ? (value as unknown as { value: PyAstNode }).value : value;
        const origin = source._type === 'Call' ? resolve(mod, getDottedName((source as PyCall).func) || '') : '';
        for (const name of assign.targets.flatMap((t) => extractTargetIdentifiers(t))) {
          assigned.set(name, value);
          if (leaksSecret(value, scope)) scope.tainted.add(name);
          // Bytes off the network or a queue.
          if (/^(?:requests|httpx)\.(?:get|post|request)$|(?:^|\.)(?:urlopen|lpop|rpop|blpop|brpop|recv|recvfrom)$/.test(origin)) fetched.add(name);
          if (/\.join$/.test(origin) && contains(value, (n) => members.has(getDottedName(n) || ''))) joined.set(name, line);
        }
      } else if (node._type === 'For') {
        const loop = node as unknown as { iter: PyAstNode; target: PyAstNode; body: PyAstNode[] };
        const iter = getDottedName(loop.iter) || '';
        if (/\.(?:namelist|getnames|infolist|getmembers)\(\)$/.test(iter)) for (const n of extractTargetIdentifiers(loop.target)) members.add(n);
        // `for k, v in request.json.items(): setattr(obj, k, v)` with nothing limiting `k`.
        const body = { _type: 'Module', body: loop.body } as unknown as PyAstNode;
        if (/(?:^|\.)request\.(?:json|data|POST|form|get_json\(\))(?:\.\w+)*\.items\(\)$/.test(iter) && !contains(body, (n) => n._type === 'If')) {
          walkPyAst(body, (n) => {
            if (n._type === 'Call' && getDottedName((n as PyCall).func) === 'setattr') emit(MASS_ASSIGN, n.lineno || line);
          });
        }
      } else if (node._type === 'Call') {
        const call = node as PyCall;
        const raw = getDottedName(call.func) || '';
        const d = resolve(mod, raw);
        const short = raw.split('.').pop() || '';
        const receiver = raw.slice(0, raw.length - short.length - 1);

        if (raw === 'print' || (LOG_METHOD.test(short) && /log/i.test(receiver))) {
          const logged = [...call.args, ...call.keywords.filter((k) => k.arg !== 'exc_info').map((k) => k.value)];
          if (logged.some((a) => leaksSecret(a, scope))) emit(LOGGED_SECRET, line);
        }
        if (/^(?:pickle|dill|cPickle)\.loads?$/.test(d)) {
          const data = call.args[0];
          if (contains(data, (n) => fetched.has(getDottedName(n)?.split('.')[0] || ''))) emit(PICKLE_REMOTE, line);
        }
        if (short === 'open' && (joined.has(getDottedName(call.args[0]) || '') || contains(call.args[0], (n) => members.has(getDottedName(n) || ''))) && /w|a/.test(extractConstString(call.args[1]) || '')) {
          emit(UNSAFE_EXTRACT, line);
        }
        if (usesTar && short === 'extract' && !getKeywordArg(call, 'filter') && members.has(getDottedName(call.args[0]) || '')) emit(UNSAFE_EXTRACT, line);
        if (/^subprocess\./.test(d) && extractConstBool(getKeywordArg(call, 'shell')) === true && call.args[0]) {
          const command = assigned.get(getDottedName(call.args[0]) || '') ?? call.args[0];
          const built = command._type === 'JoinedStr' || command._type === 'BinOp';
          if (built && isTask && isArgument(command) && !contains(command, (n) => /quote$/.test(getDottedName(n) || ''))) emit(SHELL, line);
        }
        const fromRequest = contains(call, (n) => /^request\.(?:GET|POST|args|form|query_params)$/.test(getDottedName(n) || ''));
        if (unscoped && (isArgument(call) || fromRequest)) {
          const byId = call.args.length === 0 && call.keywords.length === 1 && /^(?:pk|id)$/.test(call.keywords[0].arg || '');
          const get = /^(\w+)\.(?:objects|query)\.(?:get|get_or_404)$/.exec(raw) ?? (byId ? /^(\w+)\.objects\.filter$/.exec(raw) : null);
          const model = short === 'get_object_or_404' && call.args.length === 1 && call.keywords.length === 1 ? getDottedName(call.args[0]) : get?.[1];
          if (model && !isSharedModel(graph, mod, model) && !ownershipReported(fn.line, fn.endLine)) emit(UNSCOPED, line);
        }
        if (openView && /^(?:delete|update|save|create)$/.test(short) && /\.objects\b/.test(raw)) emit(OPEN_ACCESS, line);
      }
      return;
    });
  }
}

function checkClassesAndCalls(graph: PythonProjectGraph, mod: PyModuleInfo, emit: Emit): void {
  for (const cls of mod.classes.values()) {
    const meta = cls.node.body.find((n) => n._type === 'ClassDef' && (n as unknown as { name: string }).name === 'Meta') as unknown as { body: PyAstNode[] } | undefined;
    if (cls.bases.some((b) => /ModelSerializer$|ModelForm$/.test(b))) {
      for (const item of meta?.body || []) {
        const a = item as unknown as PyAssign;
        if (item._type !== 'Assign') continue;
        const option = getDottedName(a.targets[0]);
        const excludesNothing = option === 'exclude' && /^(?:List|Tuple)$/.test(a.value._type) && !(a.value as unknown as { elts: unknown[] }).elts.length;
        if (excludesNothing || (option === 'fields' && extractConstString(a.value) === '__all__')) emit(MASS_ASSIGN, item.lineno || cls.line);
      }
    }
    const queryset = cls.classAttributes.get('queryset');
    if (queryset && cls.bases.some((b) => /(?:^|\.)ModelViewSet$/.test(b)) && isAllowAny(cls.classAttributes.get('permission_classes'))) {
      emit(OPEN_ACCESS, queryset.lineno || cls.line);
    }
  }
  walkPyAst(mod.parsed.ast!, (node) => {
    if (node._type === 'Assign') {
      const a = node as unknown as PyAssign;
      const target = a.targets.map((t) => getDottedName(t) || targetName(t)).join(' ');
      if (/(?:accept_content|ACCEPT_CONTENT|task_serializer|TASK_SERIALIZER)$/.test(target) && contains(a.value, (n) => extractConstString(n) === 'pickle')) {
        emit(PICKLE_CONFIG, node.lineno || 1);
      }
    } else if (node._type === 'Call') {
      const call = node as PyCall;
      const raw = getDottedName(call.func) || '';
      const d = resolve(mod, raw);
      if (d === 'tempfile.mktemp') emit(MKTEMP, node.lineno || 1);
      if (/(?:^|\.)jwt\.get_unverified_claims$/.test(d)) emit(JWT_CLAIMS, node.lineno || 1);
      if (/\.extractall$/.test(raw) && !getKeywordArg(call, 'filter') && !getKeywordArg(call, 'members') && Array.from(mod.imports.values()).some((i) => i.rawModule === 'tarfile' || i.importedName === 'tarfile')) {
        emit(UNSAFE_EXTRACT, node.lineno || 1);
      }
    }
    return;
  });
}

const AUTH_HINT = /auth|user|token|key|admin|perm|secur|login|verify|current|require|session|header|identity|principal|credential/i;

/**
 * A Flask or FastAPI route that deletes records (or sits under /admin) with no sign of authentication:
 * no decorator, dependency or reference to a caller, and no application-wide hook that rejects requests.
 */
function checkAnonymousRoutes(graph: PythonProjectGraph, mod: PyModuleInfo, emit: Emit, reported: (from: number, to: number) => boolean): void {
  const gated = Array.from(graph.modules.values()).some((m) =>
    m.allFunctions.some(
      (f) =>
        f.decorators.some((d) => /before_(?:app_)?request$|\.middleware$/.test(d.dottedName)) &&
        contains(f.node, (n) => n._type === 'Raise' || /(?:^|\.)abort$/.test(getDottedName(n) || '')),
    ),
  );
  if (gated) return;
  for (const route of graph.routes) {
    const fn = route.handlerFunction;
    if (!fn || route.file !== mod.file || (route.framework !== 'Flask' && route.framework !== 'FastAPI')) continue;
    if (!route.methods.includes('DELETE') && !/\/admin\b/.test(route.path)) continue;
    if (route.authMarkers.length || route.hasUnresolvedAuthHelper || route.dependencyCallables.some((d) => AUTH_HINT.test(d.name))) continue;
    if (fn.decorators.length > 1 || fn.params.some((p) => AUTH_HINT.test(`${p} ${fn.paramAnnotations[p] || ''}`))) continue;
    if (contains(fn.node, (n) => AUTH_HINT.test(getDottedName(n) || '')) || reported(fn.line, fn.endLine)) continue;
    walkPyAst(fn.node, (n) => {
      if (n._type === 'Call' && /\.(?:delete|drop|remove_all|purge|destroy)$/.test(getDottedName((n as PyCall).func) || '')) {
        // The route decorator itself is `app.delete(...)`; only the body counts.
        if ((n.lineno || 0) >= fn.line) emit(OPEN_ACCESS, n.lineno || fn.line);
      }
    });
  }
}
