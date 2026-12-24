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
  type PyAssign,
  type PyAstNode,
  type PyBinOp,
  type PyCall,
  type PyDict,
  type PyJoinedStr,
} from './pythonAstParser';
import type { PyModuleInfo, PythonProjectGraph } from './pythonModuleGraph';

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
function formatsSqlData(node: PyAstNode): boolean {
  const literals: string[] = [];
  let dynamic = 0;
  const isSafeValue = (v: PyAstNode): boolean => {
    if (v._type === 'Constant') return true;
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
      if (args.some((a) => !isSafeValue(a))) dynamic++;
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
    /(?:['"]%?|=\s*|<\s*|>\s*|\blike\s+|\bvalues\s*\(\s*|,\s*)\u0000/i.test(template)
  );
}

function checkModule(mod: PyModuleInfo, emit: Emit): void {
  const ast = mod.parsed.ast!;
  const isLiteralName = (name: string) => SECRET_NAME.test(name);

  const visitScope = (scope: PyAstNode, scopeName: string) => {
    const builtSql = new Set<string>();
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
          if (formatsSqlData(assign.value)) for (const n of extractTargetIdentifiers(t)) builtSql.add(n);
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
        checkCall(mod, node as PyCall, scopeName, builtSql, emit);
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

function checkCall(mod: PyModuleInfo, call: PyCall, scopeName: string, builtSql: Set<string>, emit: Emit): void {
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
    if (text && (formatsSqlData(text) || (text._type === 'Name' && builtSql.has(getDottedName(text) || '')))) emit(SQL, line);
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
  }
  return detections;
}
