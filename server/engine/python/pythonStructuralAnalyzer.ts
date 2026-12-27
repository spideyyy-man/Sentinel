/**
 * Python rules that need no request data flow: hard-coded secrets, weak randomness and cryptography,
 * disabled verification, SQL text built by string formatting, and information exposure.
 *
 * Each rule requires the surrounding context that makes the pattern a risk (a secret-like name, a quoted
 * SQL placeholder, a broad `except`), so that ordinary use of the same APIs stays quiet.
 */

import type { Confidence, Severity, VerificationStatus } from '../../../shared/types';
import { buildCodeEvidence } from '../evidenceHelper';
import { isNotShipped } from '../filePurpose';
import { namesACredential } from '../hardcodedCredentials';
import type { RawDetection } from '../layer1ConfigSecrets';
import { onlyPeeksAtToken } from '../extendedRules';
import { getRulePerspectives } from '../threatMappingRegistry';
import {
  type PyCompare,
  codeLines,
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
  type PyListOrTuple,
} from './pythonAstParser';
import { findRouteAccessGaps, narrowedParams } from './pythonAccessModel';
import { resolvePythonCallable, type PyClassSymbol, type PyFunctionSymbol, type PyModuleInfo, type PythonProjectGraph } from './pythonModuleGraph';

import { checkBrowserTrust } from './pythonBrowserTrust';
import { checkCallerClaims, refusingConditions } from './pythonCallerClaims';
import { checkHtmlOutput } from './pythonHtmlOutput';
import { namesComeFromSchema } from './pythonSchemaNames';
const TEST_FILE = /(?:^|\/)(?:tests?|specs?|fixtures|migrations)\/|(?:^|\/)(?:test_[^/]+|conftest)\.py$|_test\.py$/;
const SECRET_NAME = /(?:secret|secret_?key|passwd|password|pwd|api_?key|private_?key|(?:auth|access|api|bearer)_?token)$/i;
const PLACEHOLDER = /^(?:\(\w+\)$|[a-z_]+=[a-z_]+$|x+|\*+|\.+|change[_-]?(?:me|this)$|your[_-]|<|\{|\$|%|example|placeholder|dummy|none$|null$|string$|str$|required$|optional$|hidden$|redacted)/i;
const SECURITY_CONTEXT = /token|session|sess_?id|passw|pwd|secret|otp|nonce|salt|api_?key|reset|csrf|auth|captcha|verif|pin_?code|cookie|referral|invite|coupon|voucher|(?:^|_)gen(?:erate)?_code$/i;
const PASSWORD_CONTEXT = /passw|pwd|pword|passphrase|(?:^|_)pass(?:$|_)/i;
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
  /** See RawDetection. */
  repeats?: string;
}

export function rule(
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
const RANDOM_SALT = rule('PY-INSECURE-RANDOM', 'weak-random', 'Predictable random value used as a salt or nonce', 'Weak Randomness', 'CWE-330', 'Medium', 'Use the secrets module (secrets.token_bytes).', 'Needs Review');
const HASH = rule('PY-WEAK-HASH', 'weak-hash', 'Password hashed with a fast, broken digest', 'Weak Cryptography', 'CWE-327', 'High', 'Use hashlib.scrypt, bcrypt or argon2 for passwords.');
const KEYED_HASH = rule('PY-WEAK-HASH', 'weak-hash', 'Signature made by hashing the key together with the message', 'Weak Cryptography', 'CWE-327', 'Medium', 'Use hmac.new(key, message, hashlib.sha256).', 'Needs Review');
const NO_PASSWORD_RULES = rule('PY-WEAK-PASSWORD-POLICY', 'weak-password-policy', 'Password checks switched off', 'Broken Authentication', 'CWE-521', 'Medium', "Keep Django's default AUTH_PASSWORD_VALIDATORS.", 'Confirmed');
const HASH_CHAIN = rule('PY-WEAK-HASH', 'weak-hash', 'SHA-1 selected by configuration', 'Weak Cryptography', 'CWE-327', 'Medium', 'Use SHA-256 or stronger.', 'Needs Review');
const HASH_FAST = rule('PY-WEAK-HASH', 'weak-hash', 'Password hashed with a single fast digest', 'Weak Cryptography', 'CWE-916', 'High', 'Use hashlib.scrypt, bcrypt or argon2 for passwords.', 'Needs Review');
const CIPHER = rule('PY-WEAK-HASH', 'weak-cipher', 'Broken cipher or ECB mode', 'Weak Cryptography', 'CWE-327', 'High', 'Use an authenticated cipher such as AES-GCM or Fernet.');
const ECB = rule('PY-WEAK-HASH', 'weak-cipher', 'Block cipher used in ECB mode', 'Weak Cryptography', 'CWE-327', 'Medium', 'Use an authenticated mode such as AES-GCM, unless a protocol of single random blocks prescribes ECB.', 'Needs Review');
const TLS = rule('PY-TLS-DISABLED', 'tls-disabled', 'TLS certificate verification disabled', 'Insecure Transport', 'CWE-295', 'High', 'Keep certificate verification enabled.');
const OLD_TLS = rule('PY-WEAK-HASH', 'weak-tls', 'Broken TLS version or option allowed', 'Weak Cryptography', 'CWE-327', 'High', 'Use ssl.create_default_context() and leave its options alone.');
const JWT = rule('PY-JWT-UNVERIFIED', 'jwt-unverified', 'JWT accepted without signature verification', 'Broken Authentication', 'CWE-347', 'Critical', 'Verify with a key and a fixed algorithm list that excludes "none".');
const COOKIE = rule('PY-INSECURE-CONFIG', 'py-cookie-flags', 'Session cookie set without HttpOnly', 'Insecure Cookie Configuration', 'CWE-1004', 'Low', 'Pass httponly=True, secure=True and samesite="Lax".');
const SQL = rule('PY-SQL-INJECTION', 'sql-injection', 'SQL statement built by string formatting', 'SQL Injection', 'CWE-89', 'High', 'Pass values as query parameters instead of formatting them into the SQL text.', 'Needs Review');
const TRACE = rule('PY-INFO-EXPOSURE', 'info-exposure', 'Error details returned to the client', 'Information Exposure', 'CWE-209', 'Low', 'Log the exception server-side and return a generic message.', 'Needs Review');
/** `str(e)` in an answer; a formatted traceback is reported place by place. */
const ERROR_TEXT: Rule = { ...TRACE, repeats: 'error-text' };
const ENVIRON = rule('PY-INFO-EXPOSURE', 'info-exposure-env', 'Process environment returned to the client', 'Information Exposure', 'CWE-200', 'High', 'Never serialize os.environ into a response.');

const PASSWORD_URL = rule('PY-PASSWORD-IN-QUERY', 'password-in-query', 'Password read from the URL', 'Sensitive Information Exposure', 'CWE-598', 'Medium', 'Accept credentials only in the body of a POST request.');
const CLIENT_ADMIN = rule('PY-CLIENT-ADMIN-FLAG', 'client-admin-flag', 'Administrator decided by a value the client sends', 'Broken Access Control', 'CWE-639', 'High', 'Take the role from the verified session or the database.', 'Needs Review');
const RESET_CODE = rule('PY-RESET-CODE-RETURNED', 'reset-code-returned', 'Reset code sent back to whoever asked for it', 'Broken Authentication', 'CWE-640', 'High', 'Send the code only to the address on file and answer the same for every account.', 'Needs Review');
const NEGATIVE = rule('PY-NEGATIVE-AMOUNT', 'negative-amount', 'Balance changed by an amount that may be negative', 'Business Logic', 'CWE-840', 'High', 'Refuse amounts that are not greater than zero before using them.', 'Needs Review');

/** What the server has to decide itself but leaves to the request; the JavaScript twin is `jsClientSays`. */
function clientSays(mod: PyModuleInfo, fn: PyFunctionSymbol, emit: Emit): void {
  const text = codeLines(mod.parsed).slice(fn.line - 1, fn.endLine).map((l) => l.replace(/(^|\s)#.*$/, '$1')).join('\n');
  const lineAt = (index: number) => fn.line + text.slice(0, index).split('\n').length - 1;
  const flag = /request\.(?:args|GET|cookies|COOKIES|headers|query_params)(?:\.get\(|\[)\s*['"](?:x-)?(?:is[-_]?)?admin(?:[-_](?:override|access|mode|flag))?['"][^)\]]*[)\]](?:\.lower\(\))?\s*(?:==\s*(?:['"](?:true|1|yes)['"]|True)|:\s*$)/im.exec(text);
  if (flag) emit(CLIENT_ADMIN, lineAt(flag.index));
  if (/reset|forgot|(?:^|_)otp/i.test(fn.name)) {
    for (const m of text.matchAll(/\b(\w*(?:token|otp|code|pin))\s*=\s*[^\n]*(?:secrets\.|random\.|uuid|generate_\w*(?:token|otp|code))/gi)) {
      const back = new RegExp(`\\breturn\\b[^\\n]*[:{=(]\\s*(?:str\\()?${m[1]}\\b(?!\\s*[=(])`).exec(text);
      if (back && !/\bdebug\b/i.test(text)) emit(RESET_CODE, lineAt(back.index));
    }
  }
  for (const m of text.matchAll(/\b(\w*(?:amount|quantity))\s*=\s*(?:float|int|Decimal)\(\s*(?:request\.\w+|data|payload|body)\b/gi)) {
    const moves = new RegExp(`\\bbalance\\s*(?:-=|=[^\\n]*-)\\s*(?:${m[1]}\\b|(?:\\?|%s|:\\w+)[^\\n]*\\b${m[1]}\\b)`, 'i').exec(text);
    if (moves && !new RegExp(`\\b${m[1]}\\s*(?:<=?|>=?)\\s*[01]\\b|\\b0\\s*<=?\\s*${m[1]}\\b|abs\\(\\s*${m[1]}|(?:valid|check|positive)\\w*\\([^)]*\\b${m[1]}\\b`, 'i').test(text)) emit(NEGATIVE, lineAt(moves.index));
  }
}

const LOGGED_SECRET = rule('PY-SECRET-LOGGING', 'secret-logging', 'Credential or secret written to logs', 'Sensitive Data in Logs', 'CWE-532', 'Medium', 'Log an identifier or a redacted value, never the credential itself.', 'Needs Review');
const UNSAFE_EXTRACT = rule('PY-PATH-TRAVERSAL', 'path-traversal', 'Archive members written outside the destination', 'Path Traversal', 'CWE-22', 'High', 'Use tarfile extractall(filter="data"), or check that each resolved member path stays inside the destination.');
const PICKLE_CONFIG = rule('PY-UNSAFE-DESER', 'unsafe-deserialization', 'Task queue accepts pickle messages', 'Unsafe Deserialization', 'CWE-502', 'High', 'Accept only JSON content.');
const PICKLE_REMOTE = rule('PY-UNSAFE-DESER', 'unsafe-deserialization', 'Network response deserialized with pickle', 'Unsafe Deserialization', 'CWE-502', 'Critical', 'Exchange JSON, or verify a signature before loading.');
const SHELL = rule('PY-CMD-INJECTION', 'command-injection', 'Shell command built from a function argument', 'Command Injection', 'CWE-78', 'High', 'Pass an argument list without shell=True.', 'Needs Review');
const JWT_CLAIMS = rule('PY-JWT-UNVERIFIED', 'jwt-unverified', 'JWT claims read without verification', 'Broken Authentication', 'CWE-347', 'High', 'Use jwt.decode with a key and a fixed algorithm list.', 'Needs Review');
const MKTEMP = rule('PY-INSECURE-TEMP', 'insecure-temp', 'Race-prone temporary file name', 'Insecure Temporary File', 'CWE-377', 'Medium', 'Use tempfile.NamedTemporaryFile or tempfile.mkstemp.');
const MASS_ASSIGN = rule('PY-MASS-ASSIGNMENT', 'mass-assignment', 'Every model field is writable from request data', 'Mass Assignment', 'CWE-915', 'Medium', 'List the writable fields explicitly.', 'Needs Review');
const OPEN_ACCESS = rule('PY-BROKEN-ACCESS', 'broken-access', 'Records can be changed without authentication', 'Broken Access Control', 'CWE-862', 'High', 'Require an authenticated, authorised user.', 'Needs Review');
const ADMIN_LOGIN = rule('PY-BROKEN-ACCESS', 'broken-access', 'Administrative route requires only a signed-in user', 'Broken Access Control', 'CWE-862', 'High', 'Check the role of the caller as well.', 'Needs Review');
const CLIENT_PRICE = rule('PY-CLIENT-PRICE', 'client-price', 'Order amount taken from the request', 'Business Logic', 'CWE-602', 'Medium', 'Look the price up on the server and compute the total from it.', 'Needs Review');
const UNSCOPED = rule('PY-IDOR-BOLA', 'idor-bola', 'Record fetched by client-supplied id without an owner check', 'Broken Object Level Authorization', 'CWE-639', 'High', 'Filter the lookup by the current user, or check permission on the result.', 'Needs Review');

const FOREIGN_SCOPE = rule('PY-IDOR-BOLA', 'idor-bola', 'Client chooses which organisation the records come from', 'Broken Object Level Authorization', 'CWE-639', 'High', 'Take the organisation from the session, or check the membership before the query.', 'Needs Review');
const PERSONAL_OPEN = rule('PY-IDOR-BOLA', 'idor-bola', 'Personal record returned to anyone who names its id', 'Broken Object Level Authorization', 'CWE-639', 'High', 'Require a sign-in and return only the record of the caller.', 'Needs Review');
const SECRET_RESPONSE = rule('PY-INFO-EXPOSURE', 'secret-response', 'Password or password hash returned to the client', 'Information Exposure', 'CWE-200', 'High', 'Serialise an explicit list of public fields.', 'Needs Review');
const LDAP = rule('PY-LDAP-INJECTION', 'ldap-injection', 'LDAP filter built from a function argument', 'LDAP Injection', 'CWE-90', 'High', 'Escape the value with ldap.filter.escape_filter_chars().', 'Needs Review');
const SQL_PIECE = rule('PY-SQL-INJECTION', 'sql-injection', 'Argument of the function used as raw SQL in a query', 'SQL Injection', 'CWE-89', 'High', 'Choose the column from a fixed table, and pass values as bound parameters.', 'Needs Review');
const SECRET_LITERAL = rule('PY-INFO-EXPOSURE', 'secret-returned', 'Internal key or token written into a reply', 'Information Exposure', 'CWE-200', 'High', 'Leave keys and tokens of the server out of every reply.', 'Needs Review');
const PLAINTEXT = rule('PY-WEAK-HASH', 'plaintext-password', 'Password stored or compared without hashing', 'Cleartext Storage of Passwords', 'CWE-256', 'High', 'Store a scrypt, bcrypt or argon2 hash and verify against it.', 'Needs Review');
const CORS = rule('PY-INSECURE-CONFIG', 'py-cors', 'Credentialed CORS accepts any origin ending', 'Permissive CORS', 'CWE-942', 'High', 'List the allowed origins, or anchor the pattern and escape its dots.');
const CORS_DEFAULT = rule('PY-INSECURE-CONFIG', 'py-cors', 'Credentialed CORS accepts every origin unless a setting changes it', 'Permissive CORS', 'CWE-942', 'High', 'Default to no foreign origin, and list the allowed ones.');
const LOGGED_PERSON = rule('PY-SECRET-LOGGING', 'personal-logging', 'Personal data written to logs', 'Sensitive Data in Logs', 'CWE-532', 'Medium', 'Log the id of the record, not the contact details in it.', 'Needs Review');
const PASSWORD_IN_ERROR = rule('PY-INFO-EXPOSURE', 'password-in-error', 'Password written into an error message', 'Information Exposure', 'CWE-209', 'Medium', 'Say that the password was wrong without repeating it.', 'Needs Review');
const KEYS_AS_GIVEN = rule('PY-WEAK-HASH', 'plaintext-api-key', 'API keys stored as given', 'Cleartext Storage of Sensitive Data', 'CWE-312', 'Medium', 'Store a SHA-256 digest of each key and compare digests.', 'Needs Review');
const PICKLE_UPLOAD = rule('PY-UNSAFE-DESER', 'unsafe-deserialization', 'Uploaded file deserialized with pickle', 'Unsafe Deserialization', 'CWE-502', 'Critical', 'Accept a data format such as JSON for uploads.', 'Needs Review');
const CONSOLE = rule('PY-INSECURE-CONFIG', 'py-debug-enabled', 'Debug console or debug mode enabled', 'Security Misconfiguration', 'CWE-489', 'Medium', 'Enable it only outside production.', 'Needs Review');
const ENUMERATION = rule('PY-INFO-EXPOSURE', 'user-enumeration', 'Login failures reveal which accounts exist', 'Information Exposure', 'CWE-204', 'Low', 'Answer unknown accounts and wrong passwords identically.', 'Needs Review');
const CARD = rule('PY-INFO-EXPOSURE', 'card-data-storage', 'Card security code stored', 'Cleartext Storage of Sensitive Data', 'CWE-312', 'High', 'Never keep the security code after authorisation.', 'Needs Review');
const DEBUG = rule('PY-INSECURE-CONFIG', 'py-debug-default', 'Debug mode is on unless the environment turns it off', 'Security Misconfiguration', 'CWE-489', 'Medium', 'Default debug to off.', 'Needs Review');

export type Emit = (r: Rule, line: number, reaches?: string) => void;

/** Salts and nonces have to be unique rather than secret. */
const randomRule = (name: string) => (/salt|nonce/i.test(name) ? RANDOM_SALT : RANDOM);

/** Last segment of a name, attribute or string subscript: `app.config["SECRET_KEY"]` -> `SECRET_KEY`. */
function targetName(node: PyAstNode): string {
  if (node._type === 'Subscript') return extractConstString((node as unknown as { slice: PyAstNode }).slice) || '';
  return (getDottedName(node) || '').split('.').pop() || '';
}

function literalSecret(value: PyAstNode | null | undefined, name: string): boolean {
  if (!value || value._type !== 'Constant') return false;
  const raw = (value as unknown as { value: unknown }).value;
  const text = typeof raw === 'string' ? raw : (raw as { __bytes__?: boolean; value?: string } | null)?.__bytes__ ? (raw as { value: string }).value : null;
  if (!text || text.length < 3 || /\s|^\/|^https?:/i.test(text) || PLACEHOLDER.test(text) || namesACredential(name, text)) return false;
  // `AWS_SECRET = r"(?<![A-Za-z])..."` is the pattern that finds secrets.
  if (/\(\?(?:[:=!]|<[=!])/.test(text)) return false;
  // `'Password': 'Updated.'` is a message.
  if (/^[A-Z][a-z]+[.!]$/.test(text)) return false;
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
export function resolve(mod: PyModuleInfo, dotted: string): string {
  const [head, ...rest] = dotted.split('.');
  const imp = mod.imports.get(head);
  if (!imp || (!imp.importedName && imp.rawModule.startsWith(`${head}.`))) return dotted;
  const base = imp.importedName ? (imp.rawModule ? `${imp.rawModule}.${imp.importedName}` : imp.importedName) : imp.rawModule;
  return [base, ...rest].join('.');
}

/** True when a formatted value sits where SQL expects data (inside quotes or after a comparison). */
function formatsSqlData(node: PyAstNode, numeric: Set<string> = new Set(), mod?: PyModuleInfo): boolean {
  // `numeric` also holds names only ever bound to values that cannot carry SQL (see `harmlessNames`).
  const literals: string[] = [];
  let dynamic = 0;
  const isSafeValue = (v: PyAstNode): boolean => {
    if (v._type === 'Constant') return true;
    if (v._type === 'Name' && numeric.has(getDottedName(v)!)) return true;
    if (mod && isHarmlessValue(mod, v, new Map())) return true;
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

/** Numbers, entries of a constant table and operator configuration: nothing a client wrote. */
function isHarmlessValue(mod: PyModuleInfo, value: PyAstNode, known: Map<string, boolean>): boolean {
  if (value._type === 'Constant') return true;
  // `limit.strip()` and `limit.replace(...)` stay as harmless as `limit`.
  if (value._type === 'Call' && (value as PyCall).func._type === 'Attribute') {
    const receiver = (value as PyCall).func as unknown as { value: PyAstNode; attr: string };
    if (/^(?:strip|lstrip|rstrip|lower|upper|replace)$/.test(receiver.attr) && known.get(getDottedName(receiver.value) || '') &&
        (value as PyCall).args.every((a) => a._type === 'Constant')) return true;
  }
  if (value._type === 'IfExp') {
    const either = value as unknown as { body: PyAstNode; orelse: PyAstNode };
    return isHarmlessValue(mod, either.body, known) && isHarmlessValue(mod, either.orelse, known);
  }
  if (value._type === 'Name' && known.get(getDottedName(value)!)) return true;
  // `", ".join("?" for _ in rows)` and `", ".join(COLUMNS)`
  if (value._type === 'Call' && extractConstString(((value as PyCall).func as unknown as { value?: PyAstNode }).value) !== null && (value as unknown as { func: { attr?: string } }).func.attr === 'join') {
    const parts = (value as PyCall).args[0];
    const repeated = parts?._type === 'BinOp' && (parts as PyBinOp).op === 'Mult' ? (parts as PyBinOp).left : /^(?:GeneratorExp|ListComp)$/.test(parts?._type ?? '') ? (parts as unknown as { elt: PyAstNode }).elt : undefined;
    const list = repeated?._type === 'List' ? repeated : parts?._type === 'Name' ? mod.topLevelAssigns.get(getDottedName(parts)!)?.value : parts;
    return repeated?._type === 'Constant' || (/^(?:List|Tuple|Set)$/.test(list?._type ?? '') && (list as unknown as { elts: PyAstNode[] }).elts.every((e) => e._type === 'Constant'));
  }
  const constantTable = (node: PyAstNode | undefined) => {
    const table = node?._type === 'Name' ? mod.topLevelAssigns.get(getDottedName(node)!)?.value : node;
    return table?._type === 'Dict' && (table as PyDict).values.every((v) => v._type === 'Constant');
  };
  if (value._type === 'Subscript') {
    const base = (value as unknown as { value: PyAstNode; slice: PyAstNode }).value;
    // `config["DB_NAME"]`: the operator's own settings
    if (/(?:^|[._])(?:config|settings|conf)$/i.test(getDottedName(base) || '') && extractConstString((value as unknown as { slice: PyAstNode }).slice) !== null) return true;
    return constantTable(base) || resolve(mod, getDottedName(base) || '') === 'os.environ';
  }
  if (value._type !== 'Call') return false;
  const call = value as PyCall;
  const d = resolve(mod, getDottedName(call.func) || '');
  if (/^(?:int|float|len)$/.test(d) || d === 'os.getenv' || d === 'os.environ.get') return true;
  // `hash_password("demo")`: a project function given nothing but constants, unless it reads input by itself.
  const own = call.func._type === 'Name' ? mod.functions.get(getDottedName(call.func)!) : undefined;
  if (own && call.args.length > 0 && [...call.args, ...call.keywords.map((k) => k.value)].every((a) => a._type === 'Constant') &&
      !contains(own.node, (n) => /^(?:request|input|environ|session|cursor|conn|db)$/.test(n._type === 'Name' ? getDottedName(n)! : ''))) return true;
  if (d === 'str') return !!call.args[0] && isHarmlessValue(mod, call.args[0], known);
  return call.func._type === 'Attribute' && (call.func as unknown as { attr: string }).attr === 'get' &&
    constantTable((call.func as unknown as { value: PyAstNode }).value) && (!call.args[1] || call.args[1]._type === 'Constant');
}

/** Names whose latest assignment in the scope is harmless. */
function harmlessNames(mod: PyModuleInfo, scope: PyAstNode): string[] {
  const state = new Map<string, boolean>();
  // `{k: v for k, v in data.items() if k in ALLOWED}` can only hold the listed keys.
  const lists = new Set<string>();
  const literalList = (node: PyAstNode | undefined) => !!node && /^(?:List|Set|Tuple)$/.test(node._type) &&
    (node as unknown as { elts: PyAstNode[] }).elts.every((e) => e._type === 'Constant');
  const allowedKeys = (node: PyAstNode): boolean => {
    if (node._type !== 'DictComp') return false;
    const comp = node as unknown as { key: PyAstNode; generators: { ifs: PyAstNode[] }[] };
    const key = getDottedName(comp.key);
    return !!key && comp.generators.some((g) => g.ifs.some((test) => {
      const cmp = test as PyCompare;
      if (test._type !== 'Compare' || cmp.ops?.[0] !== 'In' || getDottedName(cmp.left) !== key) return false;
      const right = cmp.comparators[0];
      return literalList(right) || lists.has(getDottedName(right) || '') || literalList(mod.topLevelAssigns.get(getDottedName(right) || '')?.value);
    }));
  };
  walkPyAst(scope, (n) => {
    if (n !== scope && (n._type === 'FunctionDef' || n._type === 'AsyncFunctionDef' || n._type === 'ClassDef')) return false;
    if (n._type === 'Call') {
      const [name, method] = (getDottedName((n as PyCall).func) || '').split('.');
      if (method === 'update' && state.get(name) && !(n as PyCall).args.every(allowedKeys)) state.set(name, false);
    }
    // `for name in ["a", "b"]:`
    if (n._type === 'For') {
      const loop = n as unknown as { target: PyAstNode; iter: PyAstNode };
      const constant = literalList(loop.iter) || lists.has(getDottedName(loop.iter) || '');
      for (const name of extractTargetIdentifiers(loop.target)) state.set(name, constant);
    }
    if (n._type === 'Assign') {
      const a = n as unknown as PyAssign;
      for (const t of a.targets) for (const name of extractTargetIdentifiers(t)) {
        if (literalList(a.value)) lists.add(name);
        state.set(name, isHarmlessValue(mod, a.value, state) || allowedKeys(a.value));
      }
    }
    return;
  });
  return [...state].filter(([, safe]) => safe).map(([name]) => name);
}

/** `with zipfile.ZipFile(p) as z: z.extractall(d)`: zipfile drops `..` and absolute paths itself, tarfile does not. */
function fromZip(mod: PyModuleInfo, raw: string, line: number): boolean {
  const name = raw.replace(/\.extractall$/, '');
  const opened = mod.parsed.lines.slice(0, line).reverse().find((l) => new RegExp(`\\bas\\s+${name}\\s*:|(?:^|\\s)${name}\\s*=[^=]`).test(l));
  return /^\w+$/.test(name) && /\bZipFile\(/.test(opened ?? '');
}

/** `for member in tar.getmembers(): if not inside(...): raise` above the extraction. */
function membersChecked(mod: PyModuleInfo, line: number): boolean {
  const above = mod.parsed.lines.slice(Math.max(0, line - 13), line - 1).join('\n').split(/\n(?=\s*def )/).pop()!;
  return /\bgetmembers\(\)[^]*\bif\b[^]*\braise\b/.test(above);
}

/** The module-level constant a name stands for, with the line that defines it. */
function moduleConstant(mod: PyModuleInfo, node: PyAstNode | null | undefined): { node: PyAstNode; line: number } | null {
  if (node?._type !== 'Name') return null;
  const top = mod.topLevelAssigns.get(getDottedName(node)!);
  return top?.value._type === 'Constant' ? { node: top.value, line: top.line } : null;
}

/** `os.getenv("SERVICE_PASSWORD", "password")`: the committed fallback is the credential when the variable is unset. */
function checkEnvDefault(d: string, call: PyCall, line: number, emit: Emit): void {
  if (d !== 'os.getenv' && d !== 'os.environ.get') return;
  const name = extractConstString(call.args[0]) || '';
  const fallback = call.args[1] ?? getKeywordArg(call, 'default');
  if (fallback?._type !== 'Constant') return;
  const value = (fallback as unknown as { value: unknown }).value;
  if (SECRET_NAME.test(name) && typeof value === 'string' && value.length >= 3 && !/\s|^\/|^https?:/i.test(value) && !PLACEHOLDER.test(value)) emit(SECRET, line);
  if (/(?:^|_)DEBUG$/i.test(name) && (value === true || /^(?:true|1)$/i.test(String(value)))) emit(DEBUG, line);
}

function checkModule(mod: PyModuleInfo, emit: Emit): void {
  const ast = mod.parsed.ast!;
  const isLiteralName = (name: string) => SECRET_NAME.test(name);

  const sessions = new Set<string>();
  walkPyAst(ast, (n) => {
    if (n._type !== 'Assign') return;
    const a = n as unknown as PyAssign;
    if (a.value._type === 'Call' && /^(?:requests\.(?:S|s)ession|httpx\.Client)$/.test(resolve(mod, getDottedName((a.value as PyCall).func) || ''))) {
      for (const t of a.targets) sessions.add(getDottedName(t) || '');
    }
  });

  // A request's own Origin echoed back with credentials, with nothing comparing it first.
  for (const fn of mod.allFunctions) {
    const origins = new Set<string>();
    let echo = 0;
    let credentials = false;
    let compared = false;
    const isOrigin = (node: PyAstNode | undefined): boolean => !!node && (origins.has(getDottedName(node) || '') ||
      /(?:^|\.)request\.origin$/.test(getDottedName(node) || '') ||
      contains(node, (x) => /^(?:HTTP_)?origin$/i.test(extractConstString(x) || '')) && contains(node, (x) => /request\.(?:headers|META|environ)/.test(getDottedName(x) || '')));
    const header = (name: string, value: PyAstNode, line: number) => {
      if (/^access-control-allow-origin$/i.test(name) && isOrigin(value)) echo = line;
      if (/^access-control-allow-credentials$/i.test(name) && (extractConstBool(value) === true || /^true$/i.test(extractConstString(value) || ''))) credentials = true;
    };
    // `if origin is not None` only asks whether the header was sent.
    const presence = (x: PyAstNode) => x._type === 'Compare' && (x as unknown as { comparators: PyAstNode[] }).comparators.every((c) => c._type === 'Constant' && !extractConstString(c));
    const asks = (x: PyAstNode) => x._type === 'Call' && !/\.get$/.test(getDottedName((x as PyCall).func) || '');
    walkPyAst(fn.node, (n) => {
      if (n._type === 'If') {
        const test = (n as unknown as { test: PyAstNode }).test;
        if (contains(test, (x) => (x._type === 'Compare' && !presence(x)) || asks(x)) && contains(test, isOrigin)) compared = true;
      }
      // `resp.headers.add(name, value)` and `{'Access-Control-Allow-Origin': origin}`
      if (n._type === 'Call' && /(?:headers\.(?:add|set|setdefault)|\.set_header|\.send_header)$/.test(getDottedName((n as PyCall).func) || '') && (n as PyCall).args.length >= 2) header(extractConstString((n as PyCall).args[0]) || '', (n as PyCall).args[1], n.lineno || fn.line);
      if (n._type === 'Dict') (n as PyDict).keys.forEach((k, i) => header((k && extractConstString(k)) || '', (n as PyDict).values[i], (n as PyDict).values[i].lineno || fn.line));
      if (n._type !== 'Assign') return;
      const a = n as unknown as PyAssign;
      for (const t of a.targets) {
        if (t._type === 'Name') { if (isOrigin(a.value)) origins.add(getDottedName(t)!); continue; }
        if (t._type === 'Subscript') header(extractConstString((t as unknown as { slice: PyAstNode }).slice) || '', a.value, n.lineno || fn.line);
      }
    });
    if (echo && credentials && !compared) emit(CORS, echo);
  }

  const visitScope = (scope: PyAstNode, scopeName: string) => {
    const builtSql = new Set<string>();
    const locals = new Map<string, PyAstNode>();
    const params = (scope as unknown as { args?: { args?: PyArg[]; kwonlyargs?: PyArg[] } }).args;
    const numeric = new Set(
      [...(params?.args || []), ...(params?.kwonlyargs || [])]
        .filter((a) => /^(?:int|float|bool)$/.test(getDottedName(a.annotation) || ''))
        .map((a) => a.arg),
    );
    for (const name of harmlessNames(mod, scope)) numeric.add(name);
    walkPyAst(scope, (node) => {
      if (node !== scope && (node._type === 'FunctionDef' || node._type === 'AsyncFunctionDef')) {
        visitScope(node, (node as unknown as { name: string }).name);
        return false;
      }
      const line = node.lineno || 1;

      if (node._type === 'AugAssign') {
        // `ctx.options &= ~ssl.OP_NO_SSLv3` switches a retired protocol back on.
        const change = node as unknown as { op?: unknown; target: PyAstNode; value: PyAstNode };
        if (/\.options$/.test(getDottedName(change.target) || '') && change.value._type === 'UnaryOp' && contains(change.value, (x) => /^ssl\.OP_NO_(?:SSLv2|SSLv3|TLSv1|TLSv1_1|COMPRESSION)$/.test(resolve(mod, getDottedName(x) || '')))) emit(OLD_TLS, line);
      }
      if (node._type === 'Assign' || node._type === 'AnnAssign') {
        const assign = node as unknown as PyAssign & { target?: PyAstNode };
        // A context that stops checking the peer. A server context (CLIENT_AUTH, TLS_SERVER) never had one to check.
        if (assign.value && resolve(mod, getDottedName(assign.value) || '') === 'ssl.CERT_NONE') {
          for (const t of assign.targets || []) {
            const [context, field] = (getDottedName(t) || '').split(/\.(?=verify_mode$)/);
            if (field && !isServerContext(mod, scope, context)) emit(TLS, line);
          }
        }
        for (const t of assign.targets || []) {
          const [session, field] = (getDottedName(t) || '').split(/\.(?=verify$)/);
          if (field && extractConstBool(assign.value) === false && sessions.has(session)) emit(TLS, line);
        }
        const targets = assign.targets || (assign.target ? [assign.target] : []);
        if (!assign.value) return;
        // `app.debug = True` on the app object is the same switch as `app.run(debug=True)`.
        if (extractConstBool(assign.value) === true && targets.some((t) => {
          const [app, ...field] = (getDottedName(t._type === 'Subscript' ? (t as unknown as { value: PyAstNode }).value : t) || '').split('.');
          const made = mod.routerInstances.get(app)?.kind === 'Flask' || (new RegExp(`^[ \\t]+${app}\\s*=\\s*(?:\\w+\\.)?(?:Flask|Quart)\\(`, 'm').test(mod.parsed.content) && !onlySometimes(mod, line));
          return made && (field.join('.') === 'debug' || (field.join('.') === 'config' && targetName(t) === 'DEBUG'));
        })) emit(CONSOLE, line);
        for (const t of targets) {
          const name = targetName(t);
          if (t._type === 'Name') locals.set(name, assign.value);
          if (isLiteralName(name) && literalSecret(assign.value, name)) emit(SECRET, line);
          // Bytes of exactly an AES key's length, in a name that says key.
          const bytes = (assign.value as unknown as { value?: { __bytes__?: boolean; value?: string } | null }).value;
          if (scope === ast && assign.value._type === 'Constant' && bytes?.__bytes__ && /^(?:(?:AES|ENCRYPTION|CIPHER|CRYPTO|SIGNING|MASTER|HMAC|FERNET)_?)?KEY$/i.test(name) && [16, 24, 32, 44].includes(bytes.value?.length ?? 0)) emit(SECRET, line);
          if (scope === ast && name === 'AUTH_PASSWORD_VALIDATORS' && assign.value._type === 'List' && !(assign.value as unknown as { elts: PyAstNode[] }).elts.length && !/(?:dev|local|test|ci)\w*\.py$/i.test(mod.file)) emit(NO_PASSWORD_RULES, line);
          if (scope === ast && /^(?:\w+_)?KEY$/.test(name) && assign.value._type === 'Constant' && (bytes?.value ?? extractConstString(assign.value) ?? '').length >= 8 && encryptsWith(mod, name)) emit(SECRET, line);
          if (formatsSqlData(assign.value, numeric, mod)) for (const n of extractTargetIdentifiers(t)) builtSql.add(n);
          if (SECURITY_CONTEXT.test(name) && usesWeakRandom(mod, assign.value)) emit(randomRule(name), line);
        }
      } else if (node._type === 'Return') {
        const value = (node as unknown as { value?: PyAstNode }).value;
        if (value && SECURITY_CONTEXT.test(scopeName) && usesWeakRandom(mod, value)) emit(randomRule(scopeName), line);
      } else if (node._type === 'Dict') {
        const dict = node as PyDict;
        dict.keys.forEach((k, i) => {
          const key = k ? extractConstString(k) : null;
          if (!key) return;
          if (isLiteralName(key) && literalSecret(dict.values[i], key) && !namesACredential(key, extractConstString(dict.values[i]) ?? '', true)) emit(SECRET, dict.values[i].lineno || line);
          if (SECURITY_CONTEXT.test(key) && usesWeakRandom(mod, dict.values[i])) emit(randomRule(key), dict.values[i].lineno || line);
        });
      } else if (node._type === 'Attribute') {
        if (/(?:^|\.)MODE_ECB$/.test(getDottedName(node) || '')) emit(ECB, line);
      } else if (node._type === 'Call') {
        checkCall(mod, node as PyCall, scopeName, builtSql, numeric, emit, locals);
      } else if (node._type === 'ClassDef') {
        const cls = node as unknown as { bases: PyAstNode[]; body: (PyAstNode & { target?: PyAstNode; value?: PyAstNode })[] };
        if (cls.bases.some((b) => /BaseSettings$/.test(getDottedName(b) || ''))) {
          for (const item of cls.body) {
            if (item._type === 'AnnAssign' && /debug$/i.test(getDottedName(item.target!) || '') && extractConstBool(item.value) === true) emit(DEBUG, item.lineno || line);
          }
        }
      }
      return;
    });
  };
  visitScope(ast, '');
}

function isServerContext(mod: PyModuleInfo, scope: PyAstNode, name: string): boolean {
  return contains(scope, (n) => {
    if (n._type !== 'Assign') return false;
    const a = n as unknown as PyAssign;
    return a.value._type === 'Call' && a.targets.some((t) => getDottedName(t) === name) &&
      contains(a.value, (x) => /(?:Purpose\.CLIENT_AUTH|PROTOCOL_TLS_SERVER)$/.test(resolve(mod, getDottedName(x) || '')));
  });
}

function calledNames(node: PyAstNode): string[] {
  const names: string[] = [];
  walkPyAst(node, (n) => {
    if (n._type === 'Call') names.push(getDottedName((n as PyCall).func) || '');
    return;
  });
  return names;
}

/** A name bound only to a list of literal strings longer than one character. */
function literalWords(mod: PyModuleInfo, name: PyAstNode): boolean {
  let lists = 0;
  let other = false;
  walkPyAst(mod.parsed.ast!, (n) => {
    if (n._type !== 'Assign' || !(n as unknown as PyAssign).targets.some((t) => getDottedName(t) === getDottedName(name))) return;
    const value = (n as unknown as PyAssign).value as unknown as { _type: string; elts?: PyAstNode[] };
    if (/^(?:List|Tuple)$/.test(value._type) && value.elts?.length && value.elts.every((e) => (extractConstString(e) || '').length > 1)) lists++;
    else other = true;
  });
  return lists > 0 && !other;
}

/** `random.choice(WORDS)` picks a ready-made word from a written list; characters picked from an alphabet build a value. */
function picksFromWords(mod: PyModuleInfo, list: PyAstNode | undefined): boolean {
  if (list?._type === 'Name') return literalWords(mod, list);
  const words = list?._type === 'List' || list?._type === 'Tuple' ? (list as unknown as { elts: PyAstNode[] }).elts : [];
  return words.length > 0 && words.every((e) => (extractConstString(e) || '').length > 1);
}

function usesWeakRandom(mod: PyModuleInfo, node: PyAstNode): boolean {
  // Faker invents people for seed data.
  const root = node._type === 'Call' ? (getDottedName((node as PyCall).func) || '').split('.')[0] : '';
  if (root && contains(mod.parsed.ast, (n) => n._type === 'Assign' && (n as unknown as PyAssign).targets.some((t) => getDottedName(t) === root) &&
    /(?:^|\.)Faker$/.test(getDottedName(((n as unknown as PyAssign).value as PyCall).func) || ''))) return false;
  // `generate(length=randint(20, 64))`: only the size is random.
  const sizes = new Set<PyAstNode>();
  walkPyAst(node, (n) => {
    if (n._type === 'Call') for (const k of (n as PyCall).keywords) if (/^(?:length|size|k|n|max_length|min_length)$/.test(k.arg || '')) sizes.add(k.value);
    return;
  });
  return contains(node, (n) => {
    if (n._type !== 'Call') return false;
    if (sizes.has(n)) return false;
    const d = resolve(mod, getDottedName((n as PyCall).func) || '');
    if (d === 'random.choice' && picksFromWords(mod, (n as PyCall).args[0])) return false;
    return /^random\.(?:random|randint|randrange|choice|choices|sample|getrandbits|uniform)$/.test(d) || d === 'uuid.uuid1';
  });
}

/** `password`, `password.encode()`, `bytes(password, "utf-8")`: nothing else (a salt, a server key) is mixed in. */
function isBarePassword(node: PyAstNode): boolean {
  if (node._type === 'Call') {
    const call = node as PyCall;
    const name = getDottedName(call.func) || '';
    if (call.func._type === 'Attribute' && (call.func as unknown as { attr: string }).attr === 'encode') return isBarePassword((call.func as unknown as { value: PyAstNode }).value);
    return /^(?:bytes|str|str\.encode)$/.test(name) && !!call.args[0] && isBarePassword(call.args[0]);
  }
  const name = node._type === 'Subscript' ? extractConstString((node as unknown as { slice: PyAstNode }).slice) || '' : (getDottedName(node) || '').split('.').pop() || '';
  return /^(?:\w*_)?(?:password|passwd|pwd|passw)$/i.test(name);
}

/** `password.encode() + SALT`: one constant for everybody is no salt. */
function isSaltedPassword(node: PyAstNode): boolean {
  if (node._type === 'Call' && call0Attr(node) === 'encode') return isSaltedPassword(((node as PyCall).func as unknown as { value: PyAstNode }).value);
  if (node._type !== 'BinOp' || (node as PyBinOp).op !== 'Add') return false;
  const { left, right } = node as PyBinOp;
  const salt = (n: PyAstNode) => contains(n, (x) => /(?:^|[._])[A-Z_]*SALT$|^self\.(?:password|pass|global|app|secret)_salt$/.test(getDottedName(x) || ''));
  return (isBarePassword(left) && salt(right)) || (isBarePassword(right) && salt(left));
}
const call0Attr = (node: PyAstNode) => ((node as PyCall).func as unknown as { attr?: string }).attr;

/** The line sits under a condition, such as `if os.getenv("ENV") == "dev":`. */
function onlySometimes(mod: PyModuleInfo, line: number): boolean {
  const depth = (l: string) => /^\s*/.exec(l)![0].length;
  let limit = depth(mod.parsed.lines[line - 1] ?? '');
  for (let i = line - 2; i >= 0 && limit > 0; i--) {
    const l = mod.parsed.lines[i];
    if (!l.trim() || depth(l) >= limit) continue;
    limit = depth(l);
    if (/^\s*(?:if|elif|else)\b(?!\s+__name__)/.test(l)) return true;
    if (/^\s*(?:async\s+)?def\b/.test(l)) return false;
  }
  return false;
}

function checkCall(mod: PyModuleInfo, call: PyCall, scopeName: string, builtSql: Set<string>, numeric: Set<string>, emit: Emit, locals: Map<string, PyAstNode>): void {
  const line = call.lineno || 1;
  const raw = getDottedName(call.func) || '';
  // `from jose import jwt` has the same decode/encode contract as PyJWT.
  const d = resolve(mod, raw).replace(/^jose\.jwt\./, 'jwt.');
  const attr = call.func._type === 'Attribute' ? (call.func as unknown as { attr: string }).attr : raw.split('.').pop() || '';

  for (const kw of call.keywords) {
    if (kw.arg && SECRET_NAME.test(kw.arg) && literalSecret(kw.value, kw.arg)) emit(SECRET, kw.value.lineno || line);
  }
  // `app.config.update(DEBUG=True)`, `app.config.from_mapping({...})`, also with a dict of the module.
  if (/(?:^|\.)config\.(?:update|from_mapping)$/.test(raw) && [...mod.imports.values()].some((i) => /^(?:flask|quart)$/.test(i.rawModule)) && !onlySometimes(mod, line)) {
    const tables = [...call.args, ...call.keywords.filter((k) => !k.arg).map((k) => k.value)].map((a) => (a._type === 'Name' ? mod.topLevelAssigns.get(getDottedName(a)!)?.value : a)).filter((a) => a?._type === 'Dict') as PyDict[];
    const given = [...call.keywords.map((k) => ({ key: k.arg, value: k.value })), ...tables.flatMap((t) => t.values.map((value, i) => ({ key: extractConstString(t.keys[i] ?? undefined), value })))];
    const debug = given.find((g) => g.key === 'DEBUG' && extractConstBool(g.value) === true);
    if (debug && !given.some((g) => g.key === 'TESTING')) emit(CONSOLE, debug.value.lineno || line);
  }
  const literalKeyArg =
    /(?:^|\.)Fernet$/.test(d) ? call.args[0] : d === 'jwt.encode' || d === 'jwt.decode' ? call.args[1] : undefined;
  if (literalKeyArg && literalSecret(literalKeyArg, 'signing')) emit(SECRET, line);
  const constantKey = moduleConstant(mod, literalKeyArg);
  if (constantKey && literalSecret(constantKey.node, 'signing')) emit(SECRET, constantKey.line);
  // `env = os.environ.get`
  checkEnvDefault(call.func._type === 'Name' ? resolve(mod, getDottedName(mod.topLevelAssigns.get(d)?.value) || d) : d, call, line, emit);
  // 64 or more random bits are key material, whatever the variable is called.
  if (d === 'random.getrandbits' && Number((call.args[0] as unknown as { value?: unknown })?.value) >= 64) emit(RANDOM, line);
  if (attr === 'add_middleware' && /CORSMiddleware$/.test(getDottedName(call.args[0]) || '') && extractConstBool(getKeywordArg(call, 'allow_credentials')) === true &&
      /^\^?\.\*(?!\\\.)/.test(extractConstString(getKeywordArg(call, 'allow_origin_regex')) || '')) emit(CORS, line);

  // `["*"] if ORIGINS == "*" else ORIGINS.split(",")` where the setting is "*" until somebody changes it.
  const origins = attr === 'add_middleware' && extractConstBool(getKeywordArg(call, 'allow_credentials')) === true ? getKeywordArg(call, 'allow_origins') : undefined;
  if (origins?._type === 'IfExp' && contains((origins as unknown as { body: PyAstNode }).body, (n) => extractConstString(n) === '*')) {
    const tested = [...mod.topLevelAssigns].find(([name]) => contains((origins as unknown as { test: PyAstNode }).test, (n) => getDottedName(n) === name))?.[1].value as PyCall | undefined;
    if (tested?._type === 'Call' && /^os\.(?:getenv|environ\.get)$/.test(resolve(mod, getDottedName(tested.func) || '')) && extractConstString(tested.args[1]) === '*') emit(CORS_DEFAULT, line);
  }

  const algorithm = extractConstString(call.args[0]) ?? extractConstString(moduleConstant(mod, call.args[0])?.node);
  // The payload of a token is readable by whoever holds it.
  if (d === 'jwt.encode' && call.args[0]?._type === 'Dict') {
    const claims = call.args[0] as PyDict;
    claims.keys.forEach((k, i) => { if (k && PASSWORD_FIELD.test(extractConstString(k) || '') && claims.values[i]._type !== 'Constant') emit(SECRET_RESPONSE, line); });
  }
  if (d === 'hashlib.new' && /^sha1$/i.test(algorithm || '') && moduleConstant(mod, call.args[0])) emit(HASH_CHAIN, line);
  if (/^hashlib\.(?:md5|sha1)$/.test(d) || (d === 'hashlib.new' && /^(?:md5|sha1)$/i.test(algorithm || ''))) {
    const passwordData = call.args.some((a) => contains(a, (n) => PASSWORD_CONTEXT.test(getDottedName(n) || extractConstString(n) || '')));
    if (passwordData || PASSWORD_CONTEXT.test(scopeName)) emit(HASH, line);
  }
  // One round of SHA-2 is fast too. Only when the digest of the bare password is all the function does with it.
  if (/^hashlib\.(?:sha224|sha256|sha384|sha512|sha3_\d+)$/.test(d) && call.args[0] && (isBarePassword(call.args[0]) || isSaltedPassword(call.args[0]))) emit(HASH_FAST, line);
  // `h = hashlib.new("sha256"); h.update((password + SALT).encode())`, once and not in a loop.
  if (attr === 'update' && call.args[0] && (isBarePassword(call.args[0]) || isSaltedPassword(call.args[0])) && !mod.parsed.lines.slice(Math.max(0, line - 8), line).some((l) => /^\s*(?:for|while)\b/.test(l))) {
    const digest = locals.get(raw.split('.')[0]) as PyCall | undefined;
    const kind = digest?._type === 'Call' ? resolve(mod, getDottedName(digest.func) || '') : '';
    if (/^hashlib\.(?:sha224|sha256|sha384|sha512|sha3_\d+)$/.test(kind) || (kind === 'hashlib.new' && /^sha-?(?:224|256|384|512|3)/i.test(extractConstString(digest!.args[0]) || ''))) emit(HASH_FAST, line);
  }
  if (/(?:^|\.)(?:Crypto\.Cipher|Cryptodome\.Cipher)\.(?:DES|DES3|ARC2|ARC4|Blowfish|XOR)\.new$/.test(d) || /algorithms\.(?:TripleDES|ARC4|Blowfish|IDEA)$/.test(d)) {
    emit(CIPHER, line);
  }
  if (/modes\.ECB$/.test(d)) emit(ECB, line);
  if (/^(?:requests|httpx)\./.test(d) && extractConstBool(getKeywordArg(call, 'verify')) === false) emit(TLS, line);
  if (d === 'ssl._create_unverified_context') emit(TLS, line);
  if (d === 'ssl.SSLContext' && /^ssl\.PROTOCOL_(?:SSLv2|SSLv3|TLSv1|TLSv1_1)$/.test(resolve(mod, getDottedName(call.args[0]) || ''))) emit(OLD_TLS, line);
  const requirement = getKeywordArg(call, 'cert_reqs');
  if (requirement && resolve(mod, getDottedName(requirement) || '') === 'ssl.CERT_NONE' && extractConstBool(getKeywordArg(call, 'server_side')) !== true) emit(TLS, line);

  if (d === 'jwt.decode') {
    const local = (node: PyAstNode | undefined) => (node?._type === 'Name' ? locals.get(getDottedName(node)!) ?? node : node);
    const options = local(getKeywordArg(call, 'options') ?? undefined);
    const unsigned =
      options?._type === 'Dict' &&
      (options as PyDict).keys.some((k, i) => {
        const value = (options as PyDict).values[i];
        return extractConstString(k) === 'verify_signature' && extractConstBool(moduleConstant(mod, value)?.node ?? value) === false;
      });
    const algorithms = local(getKeywordArg(call, 'algorithms') ?? undefined);
    const allowsNone = contains(algorithms, (n) => /^none$/i.test(extractConstString(n) || ''));
    // `algorithms=[header["alg"]]` lets the token pick how it is checked.
    const chosenByToken = contains(algorithms, (n) =>
      n._type === 'Subscript' && extractConstString((n as unknown as { slice: PyAstNode }).slice) === 'alg' ||
      n._type === 'Call' && /\.get$/.test(getDottedName((n as PyCall).func) || '') && extractConstString((n as PyCall).args[0]) === 'alg');
    if (unsigned || allowsNone || chosenByToken || extractConstBool(getKeywordArg(call, 'verify')) === false) {
      const name = getDottedName(call.func) || '';
      const start = mod.parsed.lines.slice(0, line - 1).join('\n').length + 1;
      if (!onlyPeeksAtToken(mod.parsed.lines.join('\n'), mod.parsed.lines.join('\n').indexOf(name, start - 1))) emit(JWT, line);
    }
  }
  const spread = call.keywords.find((k) => !k.arg)?.value;
  const flags = spread?._type === 'Name' ? mod.topLevelAssigns.get(getDottedName(spread)!)?.value : spread;
  const httpOnly = getKeywordArg(call, 'httponly') ??
    (flags?._type === 'Dict' ? (flags as PyDict).values[(flags as PyDict).keys.findIndex((k) => !!k && extractConstString(k) === 'httponly')] : undefined);
  const clears = ['expires', 'max_age'].some((k) => (getKeywordArg(call, k) as unknown as { value?: unknown } | undefined)?.value === 0);
  const cookieArg = call.args[0] ?? getKeywordArg(call, 'key') ?? getKeywordArg(call, 'name');
  const cookieName = extractConstString(cookieArg) ?? extractConstString(moduleConstant(mod, cookieArg)?.node) ?? '';
  if (attr === 'set_cookie' && !clears && /sess|token|auth|sid|jwt|logged_?in/i.test(cookieName) && extractConstBool(httpOnly) !== true) {
    emit(COOKIE, line);
  }
  if (/^(?:execute|executemany|executescript)$/.test(attr) && call.args[0]) {
    const query = call.args[0];
    const text = query._type === 'Call' && /(?:^|\.)text$/.test(getDottedName((query as PyCall).func) || '') ? (query as PyCall).args[0] : query;
    if (text && (formatsSqlData(text, numeric, mod) || (text._type === 'Name' && builtSql.has(getDottedName(text) || ''))) && !namesComeFromSchema(mod, text, line)) emit(SQL, line);
  }
}

/** `self.send(200, self.load_user(id))` in a `do_GET`: the methods whose result a hand-written server sends. */
function sentByRawServer(mod: PyModuleInfo): Set<PyFunctionSymbol> {
  const sent = new Set<PyFunctionSymbol>();
  for (const cls of mod.classes.values()) {
    for (const [name, fn] of cls.methods) {
      if (!/^do_[A-Z]+$/.test(name)) continue;
      walkPyAst(fn.node, (n) => {
        if (n._type !== 'Call' || !/^self\./.test(getDottedName((n as PyCall).func) || '')) return;
        for (const arg of (n as PyCall).args) {
          const method = arg._type === 'Call' ? cls.methods.get((getDottedName((arg as PyCall).func) || '').replace(/^self\./, '')) : undefined;
          if (method) sent.add(method);
        }
      });
    }
  }
  return sent;
}

/**
 * The block only decodes what the caller sent, so its errors tell the caller about the caller's own input:
 * `jwt.decode(token)`, `json.loads(raw)`, a pydantic model filled from the body.
 */
function onlyReadsInput(graph: PythonProjectGraph, mod: PyModuleInfo, body: PyAstNode[]): boolean {
  let reads = false;
  const harmless = (call: PyCall, depth: number): boolean => {
    const raw = getDottedName(call.func) || '';
    const d = resolve(mod, raw) || raw;
    if (/^(?:jwt\.decode|json\.loads|uuid\.UUID)$/.test(d) || (call.keywords.length === 1 && !call.keywords[0].arg && isModel(graph, raw))) return (reads = true);
    if (/^(?:int|float|str|len|dict|list|jsonify|flask\.jsonify)$/.test(d) || /^\w+\.(?:get|items|strip|split)$/.test(raw)) return true;
    const fn = depth < 2 ? resolvePythonCallable(graph, mod.file, raw).fn : undefined;
    return !!fn && fn.file === mod.file && allCalls(fn.node, (c) => harmless(c, depth + 1));
  };
  const ok = body.every((s) => allCalls(s, (c) => harmless(c, 0)));
  return ok && reads;
}

function allCalls(node: PyAstNode, test: (call: PyCall) => boolean): boolean {
  let all = true;
  walkPyAst(node, (n) => { if (n._type === 'Call' && !test(n as PyCall)) all = false; });
  return all;
}

const isModel = (graph: PythonProjectGraph, name: string) => [...graph.modules.values()].some((m) => m.classes.has(name) && new RegExp(`^class\\s+${name}\\([^)]*\\bBaseModel\\b`, 'm').test(m.parsed.content));

/** An exception of the project that is only ever raised with a text written in the code. */
function fixedMessage(graph: PythonProjectGraph, name: string): boolean {
  if (!/^\w+$/.test(name) || BROAD_EXCEPTIONS.test(name)) return false;
  let raised = 0;
  let varies = false;
  let own = false;
  for (const m of graph.modules.values()) {
    if (!m.parsed.content.includes(name)) continue;
    own ||= m.classes.has(name);
    walkPyAst(m.parsed.ast!, (n) => {
      // Subclasses are caught as well.
      if (n._type === 'ClassDef' && (n as unknown as { bases: PyAstNode[] }).bases.some((b) => getDottedName(b) === name)) varies = true;
      if (n._type !== 'Call' || getDottedName((n as PyCall).func)?.split('.').pop() !== name) return;
      raised++;
      if ((n as PyCall).keywords.length || !(n as PyCall).args.every((a) => extractConstString(a) !== null)) varies = true;
    });
  }
  return own && raised > 0 && !varies;
}

/** Exception text or the environment reaching a response, in functions that answer requests. */
function checkExposure(graph: PythonProjectGraph, mod: PyModuleInfo, emit: Emit): void {
  // `def post(self)` on a view or resource class answers requests without a route decorator.
  const viewMethods = new Set<PyAstNode>();
  walkPyAst(mod.parsed.ast!, (node) => {
    if (node._type !== 'ClassDef') return;
    const cls = node as unknown as { bases: PyAstNode[]; body: (PyAstNode & { name?: string })[] };
    if (!cls.bases.some((b) => /(?:View|ViewSet|Resource|RequestHandler)$/.test(getDottedName(b) || ''))) return;
    for (const item of cls.body) if (/^(?:get|post|put|patch|delete)$/.test(item.name || '')) viewMethods.add(item);
    return;
  });
  const sentByServer = sentByRawServer(mod);
  for (const fn of mod.allFunctions) {
    const isHandler = viewMethods.has(fn.node) || graph.routes.some((r) => r.handlerFunction === fn) || contains(fn.node, (n) => getDottedName(n) === 'self.wfile') || fn.node.decorator_list?.some((dec) => {
      const name = getDottedName(dec._type === 'Call' ? (dec as PyCall).func : dec) || '';
      return /\.(?:route|get|post|put|patch|delete|api_route|errorhandler|exception_handler)$/.test(name) || /(?:^|\.)api_view$/.test(name);
    });
    // A helper that raises HTTPException answers the request from wherever it is called.
    const raises = !isHandler && contains(fn.node, (n) => n._type === 'Raise' && contains(n, (x) => x._type === 'Call' && /(?:^|\.)HTTPException$/.test(getDottedName((x as PyCall).func) || '')));
    if (!isHandler && !raises && !sentByServer.has(fn)) continue;

    // `e` belongs to the handler it is bound in: a broad one further down says nothing about this one.
    const handlers: { name: string; from: number; to: number; internal: boolean }[] = [];
    /** Left behind after a `raise e`. */
    const unreachable = new Set<number>();
    const parses = new Set<PyAstNode>();
    walkPyAst(fn.node, (n) => {
      if (n._type === 'Try' && onlyReadsInput(graph, mod, (n as unknown as { body: PyAstNode[] }).body)) for (const h of (n as unknown as { handlers: PyAstNode[] }).handlers) parses.add(h);
      if (n._type !== 'ExceptHandler') return;
      const handler = n as unknown as { type?: (PyAstNode & { elts?: PyAstNode[] }) | null; name?: string | null; body: PyAstNode[] };
      const end = handler.body.findIndex((s) => s._type === 'Raise' || s._type === 'Return');
      for (const s of end < 0 ? [] : handler.body.slice(end + 1)) unreachable.add(s.lineno ?? 0);
      // A narrow exception's text is often a deliberate message, except when the response calls it a server fault.
      const serverFault = contains(n, (x) => x._type === 'Return' && contains(x, (c) => (c as unknown as { value?: unknown }).value === 500));
      const types = handler.type?._type === 'Tuple' ? handler.type.elts ?? [] : [handler.type];
      if (handler.name) handlers.push({ name: handler.name, from: n.lineno ?? 0, to: n.end_lineno ?? Infinity, internal: !parses.has(n) && !types.every((t) => fixedMessage(graph, getDottedName(t) || '')) && (serverFault || types.some((t) => BROAD_EXCEPTIONS.test(getDottedName(t) || ''))) });
    });

    const tainted = new Set<string>();
    const isError = (node: PyAstNode) => {
      if (node?._type !== 'Name') return false;
      const named = handlers.filter((h) => h.name === getDottedName(node));
      const line = node.lineno ?? 0;
      return (named.filter((h) => h.from <= line && line <= h.to).pop() ?? named.find((h) => h.internal))?.internal ?? false;
    };
    const leaks = (node: PyAstNode): boolean => {
      let found = false;
      walkPyAst(node, (n) => {
        // `scrub(str(e), secrets)` and `redact(...)` answer with what is left.
        if (found || (n._type === 'Call' && /(?:scrub|redact|mask|sanitize_(?:err|exc|mes))/i.test((getDottedName((n as PyCall).func) || '').split('.').pop()!))) return false;
        found = carries(n);
        return !found;
      });
      return found;
    };
    const carries = (n: PyAstNode): boolean => {
        if (n._type === 'Name') return tainted.has((n as unknown as { id: string }).id);
        if (n._type === 'FormattedValue') return isError((n as unknown as { value: PyAstNode }).value);
        // `"..." + e`, `"%s" % e`, `e.message` and `{"error": e}` all carry the exception out.
        if (n._type === 'BinOp') return [(n as unknown as PyBinOp).left, (n as unknown as PyBinOp).right].some(isError);
        if (n._type === 'Dict') return (n as PyDict).values.some(isError);
        if (n._type === 'Attribute') return /^(?:message|args)$/.test((n as unknown as { attr: string }).attr) && isError((n as unknown as { value: PyAstNode }).value);
        if (n._type !== 'Call') return false;
        const call = n as PyCall;
        const d = resolve(mod, getDottedName(call.func) || '');
        if ((call.func as unknown as { attr?: string }).attr === 'format' && [...call.args, ...call.keywords.map((k) => k.value)].some(isError)) return true;
        return /^traceback\.format_(?:exc|exception|tb|stack)$/.test(d) || ((d === 'str' || d === 'repr') && isError(call.args[0]));
      };
    const trace = contains(fn.node, (n) => /^traceback\./.test(resolve(mod, getDottedName(n) || '') || '')) ? TRACE : ERROR_TEXT;
    const environNames = new Set<string>();
    const bareEnviron = (node: PyAstNode): boolean => {
      let found = false;
      walkPyAst(node, (n, parent) => {
        if (n._type === 'Name' && environNames.has((n as unknown as { id: string }).id)) found = true;
        // `desktop_mode(os.environ)` answers with its own result; a copy, a dump or a response holds the variables.
        if (n._type === 'Call' && !/^(?:dict|list|str|repr|sorted|dumps|jsonify|\w*Response|make_response|render\w*|p?format|join|escape|encode|[A-Z]\w*)$/.test((getDottedName((n as PyCall).func) || '').split('.').pop()!)) return false;
        // `os.environ["X"]` and `os.environ.get("X")` read one value; only the whole mapping is a dump.
        if (resolve(mod, getDottedName(n) || '') === 'os.environ' && parent?._type !== 'Subscript' && parent?._type !== 'Attribute') found = true;
        return !found;
      });
      return found;
    };
    // `self.send_error(code, text)` answers the failure itself, so a later write carries the normal page.
    const answersError = contains(fn.node, (x) => x._type === 'Call' && getDottedName((x as PyCall).func) === 'self.send_error' && (x as PyCall).args.length > 1);
    let wroteError = false;
    const respond = (value: PyAstNode, line: number) => {
      if (isError(value) || leaks(value)) emit(trace, line);
      if (bareEnviron(value)) emit(ENVIRON, line);
    };

    walkPyAst(fn.node, (n) => {
      const line = n.lineno || fn.line;
      if (n._type === 'Assign' || n._type === 'AugAssign') {
        const a = n as unknown as { targets?: PyAstNode[]; target?: PyAstNode; value: PyAstNode };
        for (const t of a.targets || [a.target!]) {
          for (const name of extractTargetIdentifiers(t)) {
            if (leaks(a.value)) {
              if (answersError && !tainted.has(name) && contains(a.value, (x) => x._type === 'Call' && /^traceback\./.test(resolve(mod, getDottedName((x as PyCall).func) || '')) || isError(x))) { emit(trace, line); wroteError = true; }
              tainted.add(name);
            }
            if (bareEnviron(a.value)) environNames.add(name);
          }
        }
      } else if (n._type === 'Raise') {
        const exc = (n as unknown as { exc?: PyAstNode }).exc;
        if (exc?._type === 'Call' && /(?:^|\.)HTTPException$/.test(getDottedName((exc as PyCall).func) || '') && leaks(exc)) emit(trace, line);
      } else if (n._type === 'Return') {
        const value = (n as unknown as { value?: PyAstNode }).value;
        if (value && !raises) respond(value, line);
      } else if (n._type === 'Call' && /^(?:flask\.)?abort$/.test(resolve(mod, getDottedName((n as PyCall).func) || ''))) {
        // `abort(500, description=e)`: the error page prints the description.
        const said = [...(n as PyCall).args.slice(1), ...(n as PyCall).keywords.map((k) => k.value)];
        if (!unreachable.has(line) && said.some((a) => isError(a) || leaks(a))) emit(trace, line);
      } else if (n._type === 'Call' && getDottedName((n as PyCall).func) === 'self.wfile.write') {
        for (const arg of (n as PyCall).args) if (!wroteError) respond(arg, line); else if (bareEnviron(arg)) emit(ENVIRON, line);
      } else if (n._type === 'Call' && /^(?:flask\.flash|django\.contrib\.messages\.(?:add_message|debug|info|success|warning|error))$/.test(resolve(mod, getDottedName((n as PyCall).func) || ''))) {
        // A flash message is shown on the next page.
        if ((n as PyCall).args.some((a) => isError(a) || leaks(a))) emit(trace, line);
      }
    });
  }
}

const SECRET_FIELD_OUT = /^(?:secret_?key|jwt_secret|db_pass(?:word)?|database_password|private_?key|password_hash|hashed_password)$/i;
const PASSWORD_FIELD = /^(?:new_|old_|current_)?(?:hashed_)?pass(?:word|wd)(?:_hash)?$/i;
const PRIVILEGE_FIELD = /^(?:is_admin|is_superuser|is_staff|admin|role|roles)$/i;

/** A secret finding must not repeat the secret: blank the string values on its line (env variable names stay). */
function masked(file: { path: string; content: string; size: number }, line: number) {
  const lines = file.content.split(/\r?\n/);
  lines[line - 1] = (lines[line - 1] ?? '').replace(/(?<!(?:getenv|environ\.get)\(\s*)(["'])(?:(?!\1)[^\\]|\\.){3,}\1/g, '$1********$1');
  return { ...file, content: lines.join('\n') };
}

/** Dictionary entries named like a password anywhere in what a route handler returns, following project calls. */
const keepsPassword = (cls: PyClassSymbol) => [...cls.classAttributes.keys()].some((n) => PASSWORD_FIELD.test(n) || SECRET_FIELD_OUT.test(n));

function checkSecretResponses(graph: PythonProjectGraph, emitIn: (mod: PyModuleInfo) => Emit): void {
  const seen = new Set<string>();
  const returns = (fn: PyFunctionSymbol, depth: number, shut: string[] = []) => {
    const mod = graph.modules.get(fn.file);
    const once = `${fn.id}:${shut.join()}`;
    if (!mod || depth > 4 || seen.has(once) || TEST_FILE.test(mod.file.toLowerCase())) return;
    seen.add(once);
    const assigned = new Map<string, PyAstNode>();
    /** The model a value was queried from: `User.query.get(1)`, `session.get(User, 1)`, `select(User)`. */
    const modelOf = (node: PyAstNode, hops = 0): PyClassSymbol | undefined => {
      let found: PyClassSymbol | undefined;
      walkPyAst(node, (n) => {
        if (found || n._type !== 'Name') return !found;
        const name = getDottedName(n)!;
        const value = assigned.get(name);
        if (value && value !== node && hops < 3) found = modelOf(value, hops + 1);
        else if (/^[A-Z]/.test(name)) found = resolvePythonCallable(graph, mod.file, name).cls;
        return !found;
      });
      return found;
    };
    // `data["password"] = user.password` before `return jsonify(data)`.
    const copied = new Map<string, number>();
    const visited = new Set<PyAstNode>();
    const appended = new Map<string, PyAstNode[]>();
    /** Names holding whole rows of `SELECT * FROM users`, with the line that loaded them. */
    const rows = new Map<string, number>();
    const accountQuery = (node: PyAstNode | undefined): boolean => !!node && (node._type === 'Name'
      ? !!assigned.get(getDottedName(node)!) && assigned.get(getDottedName(node)!)!._type !== 'Name' && accountQuery(assigned.get(getDottedName(node)!))
      : contains(node, (n) => /^\s*SELECT\s+\*\s+FROM\s+(?:users?|accounts?|employees|customers|members)\b/i.test(extractConstString(n) || '')));
    const visit = (node: PyAstNode) => {
      if (visited.has(node)) return;
      visited.add(node);
      if (node._type === 'Name') {
        const line = copied.get(getDottedName(node)!) ?? rows.get(getDottedName(node)!);
        if (line) emitIn(mod)(SECRET_RESPONSE, line);
        appended.get(getDottedName(node)!)?.forEach(visit);
        const value = assigned.get(getDottedName(node)!);
        if (value) visit(value);
        return;
      }
      if (node._type === 'Dict') {
        const dict = node as PyDict;
        dict.values.forEach((value, i) => {
          const key = dict.keys[i] ? extractConstString(dict.keys[i]!) : null;
          // `"password": {"type": "string", "required": True}` describes a form field.
          const describes = value._type === 'Dict' && (value as PyDict).keys.some((k) => extractConstString(k ?? undefined) === 'type') && (value as PyDict).values.every((v) => v._type === 'Constant');
          if (key && (PASSWORD_FIELD.test(key) || SECRET_FIELD_OUT.test(key)) && value._type !== 'Constant' && !describes) emitIn(mod)(SECRET_RESPONSE, value.lineno || fn.line);
          const text = extractConstString(value);
          if (key && /^(?:(?:internal|admin|service|master|private|secret|server|api)_?(?:token|key|secret)|client_?secret)$/i.test(key) && text && text.length > 11 && !/\s|\*\*|\.\.|x{4}/i.test(text) && !PLACEHOLDER.test(text)) emitIn(mod)(SECRET_LITERAL, value.lineno || fn.line);
          visit(value);
        });
        return;
      }
      if (node._type === 'DictComp') {
        // `{c.name: getattr(self, c.name) for c in self.__table__.columns}`: every column, the password among them.
        const { generators } = node as unknown as { generators: { iter: PyAstNode; ifs: PyAstNode[] }[] };
        const owner = fn.className ? mod.classes.get(fn.className) : undefined;
        if (owner && generators.every((g) => !g.ifs.length) && /\b__(?:table__\.columns|mapper__|dict__)/.test(getDottedName(generators[0].iter) || '') && keepsPassword(owner)) emitIn(mod)(SECRET_RESPONSE, node.lineno || fn.line);
        return;
      }
      if (node._type === 'Call') {
        const call = node as PyCall;
        const raw = getDottedName(call.func) || '';
        // `user.to_dict(...)`, where `user` came from a query for the model.
        const method = call.func._type === 'Attribute' ? (call.func as unknown as { value: PyAstNode; attr: string }) : undefined;
        const model = method ? modelOf(method.value) : undefined;
        const serialises = model?.methods.get(method!.attr);
        if (serialises) {
          const passed = (p: string) => getKeywordArg(call, p) ?? call.args[serialises.params.indexOf(p) - 1];
          // `if include_secrets:` stays shut unless the call opens it.
          returns(serialises, depth + 1, serialises.params.filter((p) => extractConstBool(serialises.paramDefaults[p]) === false && (!passed(p) || extractConstBool(passed(p)) === false)));
          return;
        }
        const target = raw ? resolvePythonCallable(graph, mod.file, raw, fn.className).fn : undefined;
        if (raw === 'dict') for (const k of call.keywords) if (k.arg && PASSWORD_FIELD.test(k.arg) && k.value._type !== 'Constant') emitIn(mod)(SECRET_RESPONSE, k.value.lineno || fn.line);
        if (target) returns(target, depth + 1);
        else if (/(?:^|\.)(?:jsonify|dumps|dict|list|Response|JSONResponse|make_response)$/.test(raw)) [...call.args, ...call.keywords.map((k) => k.value)].forEach(visit);
        // `dumps(row).encode()`
        else if (call0Attr(node) === 'encode') visit((call.func as unknown as { value: PyAstNode }).value);
        return;
      }
      if (node._type === 'BinOp') {
        visit((node as PyBinOp).left);
        visit((node as PyBinOp).right);
      } else if (node._type === 'ListComp' || node._type === 'GeneratorExp') {
        const comp = node as unknown as { elt: PyAstNode; generators: { iter: PyAstNode; target: PyAstNode }[] };
        for (const g of comp.generators) if (g.target._type === 'Name') assigned.set(getDottedName(g.target)!, g.iter);
        visit(comp.elt);
        // `[dict(row) for row in rows]` is still the rows.
        const item = comp.elt._type === 'Call' && getDottedName((comp.elt as PyCall).func) === 'dict' && !(comp.elt as PyCall).keywords.length ? (comp.elt as PyCall).args[0] : comp.elt;
        const source = comp.generators[0];
        if (item?._type === 'Name' && source && getDottedName(source.target) === getDottedName(item)) visit(source.iter);
      }
      else if (node._type === 'List' || node._type === 'Tuple') (node as unknown as { elts: PyAstNode[] }).elts.forEach(visit);
    };
    /** Whether the last statement each cursor ran reads whole account rows. */
    const cursors = new Map<string, boolean>();
    const loadsRows = (value: PyAstNode): boolean => {
      const call = (value._type === 'Await' ? (value as unknown as { value: PyAstNode }).value : value) as PyCall;
      if (call._type !== 'Call') return false;
      const receiver = call.func._type === 'Attribute' ? (call.func as unknown as { value: PyAstNode }).value : undefined;
      const raw = getDottedName(call.func) || '';
      if (/\.fetch(?:all|one|many)$/.test(raw)) return !!receiver && (receiver._type === 'Call' ? accountQuery((receiver as PyCall).args[0]) : cursors.get(getDottedName(receiver) || '') === true);
      return /(?:^|[._])(?:query|query_db|execute_query|run_query|fetch_all|fetch_one|fetchall|fetchone)$/i.test(raw) && accountQuery(call.args[0]);
    };
    const closed = new Set<PyAstNode>();
    walkPyAst(fn.node, (n) => {
      if (closed.has(n)) return false;
      if (n._type === 'If' && shut.includes(getDottedName((n as unknown as { test: PyAstNode }).test) || '')) for (const s of (n as unknown as { body: PyAstNode[] }).body) closed.add(s);
      if (n._type === 'Call') {
        const call = n as PyCall;
        const receiver = call.func._type === 'Attribute' ? (call.func as unknown as { value: PyAstNode; attr: string }) : undefined;
        if (receiver?.attr === 'execute') cursors.set(getDottedName(receiver.value) || '', accountQuery(call.args[0]));
        if (receiver?.attr === 'append' && call.args[0]) appended.set(getDottedName(receiver.value) || '', [...(appended.get(getDottedName(receiver.value) || '') ?? []), call.args[0]]);
      }
      if (n._type === 'Assign') for (const t of (n as unknown as PyAssign).targets) {
        const value = (n as unknown as PyAssign).value;
        if (t._type === 'Name') {
          assigned.set(getDottedName(t)!, value);
          rows.delete(getDottedName(t)!);
          if (loadsRows(value)) rows.set(getDottedName(t)!, n.lineno || fn.line);
        }
        const item = t as unknown as { value?: PyAstNode; slice?: PyAstNode };
        if (t._type === 'Subscript' && PASSWORD_FIELD.test(extractConstString(item.slice!) || '') && /^(?:Attribute|Subscript)$/.test(value._type)) {
          // `response["user"]["password"] = row[2]` fills `response`.
          let base = item.value!;
          while (base._type === 'Subscript') base = (base as unknown as { value: PyAstNode }).value;
          copied.set(getDottedName(base) || '', n.lineno || fn.line);
        }
      }
      if (n._type === 'Return') {
        const value = (n as unknown as { value?: PyAstNode }).value;
        if (value) visit(value);
      }
    });
  };
  for (const route of graph.routes) if (route.handlerFunction) returns(route.handlerFunction, 0);
  for (const mod of graph.modules.values()) if (mod.parsed.ok) for (const fn of sentByRawServer(mod)) returns(fn, 0);
}

const UNKNOWN_ACCOUNT = /\b(?:user(?:\s?name)?|e-?mail|account)\b[^'"`]{0,20}?\b(?:not\s+(?:found|exist|registered)|does\s?(?:n[o']t| not)\s+exist|unknown)|\bno such (?:user|account)\b|\bunknown user\s?name\b(?!\s*(?:or|and|\/))|\binvalid user\s?name\b(?!\s*(?:or|and|\/))/i;
const WRONG_PASSWORD = /\b(?:wrong|incorrect|invalid)\s+password\b(?!\s+(?:format|length|hash))|\bpassword\s+(?:is\s+)?(?:not\s+correct|incorrect|wrong|invalid|does\s?(?:n[o']t| not) match)\b/i;
const HASHING = /bcrypt|argon2|scrypt|pbkdf2|hashlib|passlib|generate_password_hash|make_password|set_password|hash_password|get_password_hash|password_hash/i;

/** Debug consoles, enumerable login failures and columns that keep secrets in the clear. */
function checkDataExposure(mod: PyModuleInfo, emit: Emit, hashes: boolean): void {
  for (const fn of mod.allFunctions) {
    let unknown = 0;
    let wrong = false;
    let near = 0;
    walkPyAst(fn.node, (n) => {
      // What goes to the log is not an answer.
      if (n._type === 'Call' && /^(?:print|(?:\w*\.)*(?:logging|logger|log|_logger)\.\w+)$/i.test(getDottedName((n as PyCall).func) || '')) return false;
      const text = extractConstString(n) || '';
      // `"username " + name + " not found"`
      if (/^(?:user(?:name)?|account|e-?mail)\s$/i.test(text)) near = n.lineno || fn.line;
      if (near && /^\s(?:not found|does(?: not|n't) exist|is unknown)/i.test(text)) unknown = near;
      if (UNKNOWN_ACCOUNT.test(text)) unknown = n.lineno || fn.line;
      if (WRONG_PASSWORD.test(text)) wrong = true;
      return;
    });
    // A signed-in caller changing their own password learns nothing about other accounts.
    if (unknown && wrong && !contains(fn.node, (n) => /^(?:request\.user|current_user)\b/.test(getDottedName(n) || ''))) emit(ENUMERATION, unknown);
  }
  const tornado = [...mod.imports.values()].some((i) => i.rawModule.startsWith('tornado'));
  walkPyAst(mod.parsed.ast!, (node) => {
    const line = node.lineno || 1;
    if (node._type === 'Call') {
      const graphiql = getKeywordArg(node as PyCall, 'graphiql');
      if (graphiql && extractConstBool(graphiql) === true) emit(CONSOLE, line);
    } else if (node._type === 'Dict' && tornado) {
      const dict = node as PyDict;
      dict.keys.forEach((k, i) => {
        if (k && extractConstString(k) === 'debug' && extractConstBool(dict.values[i]) === true) emit(CONSOLE, dict.values[i].lineno || line);
      });
    } else if (node._type === 'ClassDef') {
      const cls = node as unknown as { name: string; body: (PyAstNode & { targets?: PyAstNode[]; value?: PyAstNode })[] };
      for (const item of cls.body) {
        if (item._type !== 'Assign' || !item.value) continue;
        const names = (item.targets || []).map((t) => getDottedName(t) || '');
        // The base configuration is what runs when nobody picks a development one.
        if (/^(?:Base|Production|Prod)?(?:Config|Settings)$/.test(cls.name) && names.includes('DEBUG') && extractConstBool(item.value) === true) emit(CONSOLE, item.lineno || line);
        if (item.value._type !== 'Call' || !/(?:^|\.)Column$|^(?:models|me|mongoengine|db)\.\w*Field$/.test(getDottedName((item.value as PyCall).func) || '')) continue;
        if (names.some((n) => /^(?:cvv2?|cvc2?|card_?(?:cvv|cvc))$/i.test(n))) emit(CARD, item.lineno || line);
        if (!hashes && names.some((n) => /^(?:password|passwd|pwd)$/i.test(n))) emit(PLAINTEXT, item.lineno || line);
      }
    } else {
      const text = extractConstString(node) || '';
      if (/\b(?:INSERT\s+INTO|CREATE\s+TABLE)\b[\s\S]*\b(?:cvv2?|cvc2?)\b/i.test(text)) emit(CARD, line);
      if (/\bINSERT\s+INTO\s+\w*(?:api_?keys?|access_tokens?)\w*\s*\([^)]*\b(?:api_?key|key|token|secret)\b/i.test(text) && !/hashlib|hmac|bcrypt|argon2|digest/i.test(mod.parsed.content)) emit(KEYS_AS_GIVEN, line);
      if (!hashes && /\bCREATE\s+TABLE\b[\s\S]*\b(?:password|passwd)\s+(?:TEXT|VARCHAR|CHAR)\b/i.test(text)) emit(PLAINTEXT, line);
    }
    return;
  });
}

/**
 * The value put where a statement says `password = `: 'raw' for the password itself, 'hashed' for the result of a
 * digest call or a name that holds one.
 */
function passwordInSql(mod: PyModuleInfo, node: PyAstNode): 'raw' | 'hashed' | null {
  const before = /\b(?:SELECT|UPDATE|DELETE)\b[\s\S]*\b(?:password|passwd|pwd)\s*=\s*['"]?/i;
  const placeholderAt = (text: string, placeholder: RegExp) => {
    const hit = before.exec(text);
    return hit && placeholder.test(text.slice(hit[0].length).slice(0, 2)) ? (hit[0].match(/%s|\{\w*\}/g) || []).length : -1;
  };
  let value: PyAstNode | undefined;
  if (node._type === 'BinOp') {
    const { left, right } = node as PyBinOp;
    const text = extractConstString(left);
    if (text !== null) {
      const at = placeholderAt(text, /^%s/);
      if (at >= 0) value = right._type === 'Tuple' ? (right as unknown as { elts: PyAstNode[] }).elts[at] : at === 0 ? right : undefined;
    }
    const parts: PyAstNode[] = [];
    const flatten = (n: PyAstNode) => {
      if (n._type !== 'BinOp') return void parts.push(n);
      flatten((n as PyBinOp).left);
      flatten((n as PyBinOp).right);
    };
    if (!value) {
      flatten(node);
      const at = parts.findIndex((x, i) => i > 0 && /\b(?:password|passwd|pwd)\s*=\s*['"]?\s*$/i.test(extractConstString(parts[i - 1]) || ''));
      if (at > 0 && parts.some((x) => /^\s*(?:SELECT|UPDATE|DELETE)\b/i.test(extractConstString(x) || ''))) value = parts[at];
    }
  } else if (node._type === 'JoinedStr') {
    const parts = (node as PyJoinedStr).values;
    const at = parts.findIndex((x, i) => i > 0 && x._type === 'FormattedValue' && /\b(?:password|passwd|pwd)\s*=\s*['"]?$/i.test(extractConstString(parts[i - 1]) || ''));
    if (at > 0 && /^\s*(?:SELECT|UPDATE|DELETE)\b/i.test(extractConstString(parts[0]) || '')) value = (parts[at] as unknown as { value: PyAstNode }).value;
  } else if (node._type === 'Call') {
    const call = node as PyCall;
    const func = call.func as unknown as { attr?: string; value: PyAstNode };
    const at = func.attr === 'format' ? placeholderAt(extractConstString(func.value) || '', /^\{/) : -1;
    if (at >= 0) value = call.args[at];
  }
  if (!value) return null;
  const digest = /hash|md5|sha\d|crypt|digest|pbkdf|scrypt/i;
  if (value._type === 'Call' && digest.test(getDottedName((value as PyCall).func) || '') || contains(value, (n) => n._type === 'Call' && digest.test(getDottedName((n as PyCall).func) || ''))) return 'hashed';
  const name = value._type === 'Subscript' ? extractConstString((value as unknown as { slice: PyAstNode }).slice) || '' : getDottedName(value) || '';
  if (digest.test(name)) return 'hashed';
  if (value._type === 'Name') {
    const line = value.lineno || 0;
    const fn = mod.allFunctions.filter((f) => (f.node.lineno || 0) <= line && (((f.node as unknown as { end_lineno?: number }).end_lineno) || 0) >= line).pop();
    if (fn && contains(fn.node, (n) => n._type === 'Assign' && (n as unknown as PyAssign).targets.some((t) => getDottedName(t) === name) &&
      contains((n as unknown as PyAssign).value, (c) => c._type === 'Call' && digest.test(getDottedName((c as PyCall).func) || '')))) return 'hashed';
  }
  return /(?:pass|passw|password|passwd|pwd|pword)$/i.test(name) ? 'raw' : null;
}

/** Request-body fields that decide privilege, and passwords that are never hashed. */
function checkCredentialHandling(graph: PythonProjectGraph, mod: PyModuleInfo, emit: Emit): void {
  for (const fn of mod.allFunctions) {
    const isRoute = graph.routes.some((r) => r.handlerFunction === fn);
    const assigned = new Set<string>();
    const identity = new Set<string>();
    walkPyAst(fn.node, (n) => {
      if (n._type !== 'Assign') return;
      const a = n as unknown as PyAssign;
      for (const t of a.targets) {
        if (t._type !== 'Name') continue;
        const name = getDottedName(t)!;
        // `password = request.form["password"]` is still the raw value; a hashing call is not.
        if (!(a.value._type === 'Subscript' || /\.get$/.test(a.value._type === 'Call' ? getDottedName((a.value as PyCall).func) || '' : ''))) assigned.add(name);
        if (a.value._type === 'Dict' && (a.value as PyDict).keys.some((k, i) => /^(?:user(?:name|_id)?|owner(?:_id)?|role|is_admin)$/.test((k && extractConstString(k)) || '') && (a.value as PyDict).values[i]._type !== 'Constant')) identity.add(name);
      }
    });
    const bodies = new Set<string>();
    const isWholeBody = (node: PyAstNode): boolean =>
      // `request.get_json() or {}`
      node._type === 'BoolOp' ? isWholeBody((node as unknown as { values: PyAstNode[] }).values[0])
      : node._type === 'Name'
        ? bodies.has(getDottedName(node)!)
        : /^(?:flask\.)?request\.(?:json|form|data|POST|get_json)$/.test(getDottedName(node._type === 'Call' ? (node as PyCall).func : node) || '') && !(node._type === 'Call' && (node as PyCall).args.length);
    walkPyAst(fn.node, (n) => {
      if (n._type !== 'Assign') return;
      const a = n as unknown as PyAssign;
      for (const t of a.targets) if (t._type === 'Name') {
        if (isWholeBody(a.value)) bodies.add(getDottedName(t)!);
        else bodies.delete(getDottedName(t)!);
      }
    });
    const rawPassword = (node: PyAstNode): boolean => {
      if (node._type === 'Name') return PASSWORD_FIELD.test(getDottedName(node)!) && !assigned.has(getDottedName(node)!);
      if (node._type === 'Subscript') return PASSWORD_FIELD.test(extractConstString((node as unknown as { slice: PyAstNode }).slice) || '');
      if (node._type === 'Call') {
        const call = node as PyCall;
        return /\.get$/.test(getDottedName(call.func) || '') && PASSWORD_FIELD.test(extractConstString(call.args[0]) || '');
      }
      return false;
    };
    const storedPassword = (node: PyAstNode) => {
      // `users[name]["password"]`, `user["password"]`; the one in a configuration file is the operator's.
      if (node._type === 'Subscript') {
        const { value, slice } = node as unknown as { value: PyAstNode; slice: PyAstNode };
        const root = (getDottedName(value._type === 'Subscript' ? (value as unknown as { value: PyAstNode }).value : value) || '').toLowerCase();
        if (/(?:^|_)(?:passwords|credentials)$/.test(root)) return true;
        return PASSWORD_FIELD.test(extractConstString(slice) || '') && /(?:^|[._])(?:users?|accounts?|members?|customers?|employees?|row|record|db_user|found|admins?)$/.test(root) && !bodies.has(root);
      }
      if (node._type !== 'Attribute') return false;
      const parts = (getDottedName(node) || '').split('.');
      return PASSWORD_FIELD.test(parts[parts.length - 1]) && !/^(?:self|request|form|data|body|payload)$/.test(parts[0]);
    };
    walkPyAst(fn.node, (node) => {
      if (node !== fn.node && (node._type === 'FunctionDef' || node._type === 'AsyncFunctionDef')) return false;
      const line = node.lineno || fn.line;
      if (node._type === 'Compare') {
        const cmp = node as unknown as { left: PyAstNode; ops: string[]; comparators: PyAstNode[] };
        const sides = [cmp.left, cmp.comparators[0]];
        if (cmp.ops.some((op) => /^(?:Eq|NotEq)$/.test(op)) && sides.some((side, i) => storedPassword(side) && rawPassword(sides[1 - i]))) emit(PLAINTEXT, line);
      } else if (node._type === 'Assign' && isRoute) {
        // `current_user.is_admin = request.form.get("is_admin")`
        const a = node as unknown as PyAssign;
        const fromClient = contains(a.value, (n) => /^request\.(?:json|form|args|data|POST|GET|get_json)\b/.test(getDottedName(n) || ''));
        if (fromClient && a.value._type !== 'Compare' && a.targets.some((t) => t._type === 'Attribute' && PRIVILEGE_FIELD.test((t as unknown as { attr: string }).attr))) emit(MASS_ASSIGN, line);
      } else if (node._type === 'Call') {
        const call = node as PyCall;
        const raw = getDottedName(call.func) || '';
        const attr = raw.split('.').pop() || '';
        // The whole request body spread into a model constructor, or handed to a query update.
        const spread = call.keywords.find((k) => !k.arg)?.value;
        const model = /^[A-Z]\w*$/.test(attr) ? resolvePythonCallable(graph, mod.file, raw).cls : undefined;
        const imported = mod.imports.get(raw.split('.')[0]);
        const isModel = model ? model.bases.some((b) => /(?:^|\.)(?:Model|Base|Document)$/.test(b)) : /models?(?:\.|$)/i.test(imported?.rawModule || '') && /^[A-Z]/.test(attr);
        if (isRoute && spread && isModel && isWholeBody(spread)) emit(MASS_ASSIGN, line);
        const receiver = call.func._type === 'Attribute' ? (call.func as unknown as { value: PyAstNode }).value : undefined;
        if (isRoute && attr === 'update' && receiver && contains(receiver, (n) => /\.(?:query|objects)(?:\.|$)/.test(getDottedName(n) || '')) &&
            [call.args[0], spread].some((v) => !!v && isWholeBody(v))) emit(MASS_ASSIGN, line);
        for (const kw of call.keywords) {
          if (!kw.arg) continue;
          if (/^(?:filter_by|filter|get)$/.test(attr) && /(?:query|objects)/.test(raw) && PASSWORD_FIELD.test(kw.arg) && rawPassword(kw.value)) emit(PLAINTEXT, line);
          // `User(is_admin=body.is_admin)`: the client chooses its own privilege.
          if (isRoute && PRIVILEGE_FIELD.test(kw.arg) && /^(?:[A-Z]\w*|.*\.(?:create|update))$/.test(raw) && kw.value._type === 'Attribute') {
            const [head] = (getDottedName(kw.value) || '').split('.');
            const annotation = fn.paramAnnotations[head];
            if (head === 'request' || (annotation && resolvePythonCallable(graph, mod.file, annotation).cls?.bases.some((b) => /BaseModel$/.test(b)))) emit(MASS_ASSIGN, kw.value.lineno || line);
          }
        }
        // `data = {"username": who}; data.update(request.get_json())` lets the body replace the identity.
        if (attr === 'update' && identity.has(raw.split('.')[0]) && call.args[0] && contains(call.args[0], (n) => /^request\.(?:json|get_json)(?:\(\))?$/.test(getDottedName(n) || ''))) emit(MASS_ASSIGN, line);
      } else if (node._type === 'For') {
        const loop = node as unknown as { iter: PyAstNode; target: PyAstNode; body: PyAstNode[] };
        const all = /\.items$/.test(getDottedName((loop.iter as PyCall).func) || '') ? ((loop.iter as PyCall).func as unknown as { value: PyAstNode }).value : undefined;
        if (isRoute && all && isWholeBody(all) && !loop.body.some((b) => limitsKeys(b))) for (const b of loop.body) walkPyAst(b, (n) => {
          if (n._type === 'Call' && getDottedName((n as PyCall).func) === 'setattr') emit(MASS_ASSIGN, n.lineno || line);
        });
        const match = /^(\w+)\.(?:dict|model_dump)\(\)\.items\(\)$/.exec(getDottedName(loop.iter) || '');
        const annotation = match ? fn.paramAnnotations[match[1]] : undefined;
        const model = annotation ? resolvePythonCallable(graph, mod.file, annotation).cls : undefined;
        // A model that accepts unknown fields turns the loop into "write any column".
        const open = !!model && contains(model.node, (n) => getDottedName(n) === 'Extra.allow' || extractConstString(n) === 'allow');
        const keys = extractTargetIdentifiers(loop.target).slice(0, 1);
        const body = { _type: 'Module', body: loop.body } as unknown as PyAstNode;
        if (open && !contains(body, (n) => n._type === 'Compare' && contains(n, (x) => keys.includes(getDottedName(x) || '')))) {
          walkPyAst(body, (n) => {
            if (n._type === 'Call' && getDottedName((n as PyCall).func) === 'setattr') emit(MASS_ASSIGN, n.lineno || line);
          });
        }
      }
      return;
    });
  }
  walkPyAst(mod.parsed.ast!, (node) => {
    if (node._type === 'Assign') {
      const a = node as unknown as PyAssign;
      // A column that says it holds the plain password.
      if (a.value._type === 'Call' && /(?:Field|Column)$/.test(getDottedName((a.value as PyCall).func) || '') &&
          a.targets.some((t) => /(?:clear|plain)_?(?:text_?)?(?:password|passwd|pwd)/i.test(getDottedName(t) || ''))) emit(PLAINTEXT, node.lineno || 1);
    } else if (node._type === 'Call' && /\.(?:execute|raw)$/.test(getDottedName((node as PyCall).func) || '')) {
      const query = (node as PyCall).args[0];
      const text = query && contains(query, (n) => /\bpassword\s*=\s*['"]?(?:%s|\{)/i.test(extractConstString(n) || ''));
      // The placeholder is quoted, so the value is interpolated rather than bound.
      if (text && passwordInSql(mod, query) !== 'hashed' && (query._type === 'BinOp' || query._type === 'JoinedStr' || (query._type === 'Call' && ((query as PyCall).func as unknown as { attr?: string }).attr === 'format'))) emit(PLAINTEXT, node.lineno || 1);
    }
    // The same comparison in a statement that is built first and run later, or joined with `+`.
    if (/^(?:BinOp|JoinedStr|Call)$/.test(node._type)) {
      if (passwordInSql(mod, node) === 'raw') { emit(PLAINTEXT, node.lineno || 1); return false; }
    }
    return;
  });
}

export function runPythonStructuralAnalysis(graph: PythonProjectGraph, alreadyFound: RawDetection[], clearedSql: ReadonlySet<string> = new Set()): RawDetection[] {
  // A traced flow is stronger evidence than the pattern at the same line, and so is a traced sanitiser.
  const seen = new Set(alreadyFound.map((d) => `${d.file}::${d.vulnFamily}::${d.line}`));
  for (const key of clearedSql) seen.add(key.replace('::', '::sql-injection::'));
  const detections: RawDetection[] = [];

  const emitIn = (mod: PyModuleInfo): Emit => {
    const content = mod.parsed.content;
    const file = { path: mod.file, content, size: Buffer.byteLength(content, 'utf8') };
    const emit: Emit = (r, line, reaches) => {
      const key = `${mod.file}::${r.family}::${line}`;
      if (seen.has(key) || ((r === SECRET || r.family === 'info-exposure') && isNotShipped(mod.file))) return;
      seen.add(key);
      const why = `${r.title} at ${mod.file}:${line}.`;
      detections.push({
        ruleId: r.ruleId,
        vulnFamily: r.family,
        sinkKey: `${r.family}@${line}`,
        ...(r.repeats && { repeats: r.repeats }),
        ...(reaches && { reaches }),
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
        evidence: buildCodeEvidence(r === SECRET ? masked(file, line) : file, line, 'Python AST Security Engine'),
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
    return emit;
  };
  checkSecretResponses(graph, emitIn);
  const sources = [...graph.modules.values()].filter((m) => m.parsed.ok && m.parsed.ast && !TEST_FILE.test(m.file.toLowerCase()));
  checkBrowserTrust(sources, emitIn);
  checkHtmlOutput(sources, emitIn);
  checkCallerClaims(graph, sources, emitIn);
  const hashes = [...graph.modules.values()].some((m) => HASHING.test(m.parsed.content));
  for (const mod of graph.modules.values()) {
    if (!mod.parsed.ok || !mod.parsed.ast || TEST_FILE.test(mod.file.toLowerCase())) continue;
    const emit = emitIn(mod);
    checkCredentialHandling(graph, mod, emit);
    checkModule(mod, emit);
    checkExposure(graph, mod, emit);
    checkDataExposure(mod, emit, hashes);
    checkFunctions(graph, mod, emit, (from, to) =>
      alreadyFound.some((d) => d.file === mod.file && d.vulnFamily === 'idor-bola' && d.line >= from && d.line <= to),
    );
    checkClassesAndCalls(graph, mod, emit);
    checkAnonymousRoutes(graph, mod, emit, (from, to) => alreadyFound.some((d) => d.file === mod.file && d.cweId !== 'CWE-532' && d.vulnFamily === 'idor-bola' && d.line >= from && d.line <= to));
  }
  const kinds = { open: OPEN_ACCESS, reset: OPEN_ACCESS, admin: ADMIN_LOGIN, idor: UNSCOPED, mass: MASS_ASSIGN, price: CLIENT_PRICE, scope: FOREIGN_SCOPE, personal: PERSONAL_OPEN };
  const byRules = [...alreadyFound, ...detections];
  for (const gap of findRouteAccessGaps(graph)) {
    const families = gap.kind === 'price' ? /^client-price$/ : gap.kind === 'mass' ? /^mass-assignment$/ : /^(?:idor-bola|broken-access)$/;
    // One route, one finding: a traced or more specific one stays.
    if (byRules.some((d) => d.file === gap.mod.file && families.test(d.vulnFamily) && d.line >= gap.from && d.line <= gap.to)) continue;
    emitIn(gap.mod)(kinds[gap.kind], gap.line, gap.kind === 'idor' ? gap.reaches : undefined);
  }
  return detections;
}

// ── Secrets in logs ─────────────────────────────────────────────────────────

const LOGGED_NAME = /(?:^|_)(?:(?:reset|otp|verification|login|mfa|sms)_?code|otp|password|passwd|pwd|secret|secret_?key|api_?key|private_?key|token|authorization|session_?key|credentials?|cookies?)$/i;
const NOT_A_SECRET = /^(?:has|is|num|len|next|page|csrf)_|(?:^|_)(?:eos|bos|pad|unk|sep|cls|mask|special|stop|image)_token$/i;
const LOG_METHOD = /^(?:debug|info|warning|warn|error|exception|critical|log)$/;
/** Calls that hand their argument through unchanged; anything else (len, bool, mask, hash) is assumed to reduce it. */
const PASSTHROUGH = /^(?:str|repr|dict|list|format|dumps|json|model_dump|model_dump_json|strip|lower|upper|encode|decode|join)$/;
const WHOLE_REQUEST = /^(?:self\.)?(?:request\.(?:headers|data|body|POST|form|json|cookies|META|COOKIES)|self\.headers)$/;

/** A session id opens an account only where a browser signs in with it; elsewhere it names a chat, a job or a trade. */
const SESSION_ID = /(?:^|_)session_?id$/i;
const WEB_SESSION = /cookies?\b|SessionMiddleware|\brequest\.session\b/i;
/** `private_key.exists()`, `Path(private_key)`: the name holds where the file is, not what is in it. */
const holdsPath = (mod: PyModuleInfo, name: string) =>
  new RegExp(`\\b${name}\\.(?:exists|is_file|read_text|read_bytes|expanduser|open)\\(|(?:Path|open|os\\.access|isfile|exists)\\(\\s*${name}\\b`).test(mod.parsed.content);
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
      return (secretName(id) && !holdsPath(scope.mod, id)) || (SESSION_ID.test(id) && WEB_SESSION.test(scope.mod.parsed.content)) || scope.tainted.has(id);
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
/** `ARC4.new(KEY)`, `aes_cbc_encrypt(KEY, text)`, `hashlib.sha1(KEY + msg)` */
function encryptsWith(mod: PyModuleInfo, name: string): boolean {
  return new RegExp(`\\b(?:\\w*(?:encrypt|decrypt)\\w*|(?:AES|DES3?|ARC[24]|Blowfish|ChaCha20\\w*|Fernet|hmac)(?:\\.new)?|hashlib\\.\\w+)\\(\\s*${name}\\b`).test(codeLines(mod.parsed).join('\n'));
}

function isSharedModel(graph: PythonProjectGraph, mod: PyModuleInfo, name: string): boolean {
  const cls = resolvePythonCallable(graph, mod.file, name).cls;
  return !!cls && !contains(cls.node, (n) => /AUTH_USER_MODEL$|^User$|(?:^|_)(?:owner|user)(?:_id)?$/.test(getDottedName(n) || ''));
}

function isAllowAny(node: PyAstNode | null | undefined): boolean {
  return contains(node, (n) => getDottedName(n)?.split('.').pop() === 'AllowAny');
}

/** Any test but `hasattr(row, key)` and a look at the value: those let every column through. */
const limitsKeys = (node: PyAstNode): boolean => contains(node, (n) => {
  if (n._type !== 'If') return false;
  let test = (n as unknown as { test: PyAstNode }).test;
  if (test._type === 'UnaryOp') test = (test as unknown as { operand: PyAstNode }).operand;
  const { ops, comparators } = test as PyCompare;
  return !(test._type === 'Name' || (test._type === 'Call' && getDottedName((test as PyCall).func) === 'hasattr') || (test._type === 'Compare' && /^Is/.test(ops[0]) && comparators[0]._type === 'Constant'));
});

const PERSONAL_FIELD = /^(?:(e?mail)(?:_address)?|(phone|mobile)(?:_?number)?|((?:home_|street_|postal_)?address)|(ssn|national_id|passport)(?:_number)?|(dob|birth_?date|date_of_birth)|(salary)|(iban)|(cv|resume)_text)$/i;
/** Which kinds of personal data are spelled out in what is logged; one of them alone is often only an identifier. */
function personalFields(nodes: PyAstNode[]): Set<number> {
  const kinds = new Set<number>();
  for (const node of nodes) walkPyAst(node, (n) => {
    if (n._type === 'Call' && /(?:^|_)(?:len|mask|hash|redact|anonymi[sz]e|bool|count)/i.test((getDottedName((n as PyCall).func) || '').split('.').pop()!)) return false;
    const name = n._type === 'Subscript' ? extractConstString((n as unknown as { slice: PyAstNode }).slice) : n._type === 'Attribute' || n._type === 'Name' ? (getDottedName(n) || '').split('.').pop() : null;
    const hit = PERSONAL_FIELD.exec(name ?? '');
    if (hit) kinds.add(hit.findIndex((g, i) => i > 0 && g !== undefined));
    return;
  });
  return kinds;
}

/** `"wrong passphrase {}".format(password)`, `f"... {self.password}"` */
function spellsPassword(node: PyAstNode): boolean {
  const isPassword = (n: PyAstNode | undefined) => !!n && /(?:^|\.)(?:password|passwd|passphrase)$/i.test(getDottedName(n) || '');
  const values: PyAstNode[] = [];
  if (node._type === 'JoinedStr') for (const v of (node as PyJoinedStr).values) if (v._type === 'FormattedValue') values.push((v as unknown as { value: PyAstNode }).value);
  if (node._type === 'BinOp' && extractConstString((node as PyBinOp).left) !== null) {
    const { right } = node as PyBinOp;
    values.push(...(right._type === 'Tuple' ? (right as unknown as { elts: PyAstNode[] }).elts : [right]));
  }
  if (node._type === 'Call' && call0Attr(node) === 'format' && extractConstString(((node as PyCall).func as unknown as { value: PyAstNode }).value) !== null) values.push(...(node as PyCall).args, ...(node as PyCall).keywords.map((k) => k.value));
  return values.some(isPassword);
}

/** The parameter is a number or one of a list: by its type, or because the function looks before it uses it. */
function settled(mod: PyModuleInfo, fn: PyFunctionSymbol, param: string, text = codeLines(mod.parsed).slice(fn.line, fn.endLine).join('\n')): boolean {
  const type = fn.paramAnnotations[param] ?? '';
  if (/^(?:int|float|bool|UUID|date\w*|Literal\b.*|(?:\w+\.)?\w*(?:Enum|Sort|Order|Column)\w*)$/.test(type)) return true;
  // Unlisted values are refused, the value is one of a constant list, or a helper checks or replaces it.
  return refusingConditions(text).some((c) => new RegExp(`\\b${param}\\b`).test(c) && /\bnot\b/.test(c)) ||
    new RegExp(`\\b${param}\\b[\\w.()]*\\s+in\\s+(?:[A-Z][A-Z_]+\\b|[[({])|^\\s*[\\w.]*(?:check|valid|ensure|assert)\\w*\\s*\\(?[^\\n]*\\b${param}\\b|^\\s*${param}\\s*=(?!=)|\\b${param}\\.(?:isalnum|isdigit|isidentifier)\\(`, 'm').test(text);
}

/** A caller in the project holds the value: it checked, escaped or read it there, and the taint analysis follows it from there. */
function settledByCaller(graph: PythonProjectGraph, fn: PyFunctionSymbol): boolean {
  const call = new RegExp(`(?<!def\\s)\\b${fn.name}\\(([^\\n]*)`);
  return [...graph.modules.values()].some((mod) => !/(?:^|\/)(?:tests?\/|test_|conftest)/.test(mod.file) && mod.parsed.content.includes(`${fn.name}(`) && mod.allFunctions.some((caller) => {
    if (caller === fn) return false;
    const lines = codeLines(mod.parsed).slice(caller.line, caller.endLine);
    const passed = call.exec(lines.join('\n'))?.[1].replace(/(["'])[^"']*\1/g, '""');
    // `if not directory.has(name):` is the call, not a check before it.
    const before = lines.filter((l) => !call.test(l)).join('\n');
    return !!passed && (/escape|quote|\b(?:int|float|bool)\(/.test(passed) || (passed.match(/(?<![\w.])[a-z_]\w*(?![\w.(=[])/g) ?? []).some((name) => settled(mod, caller, name, before)));
  }));
}

function checkFunctions(graph: PythonProjectGraph, mod: PyModuleInfo, emit: Emit, ownershipReported: (from: number, to: number) => boolean): void {
  for (const fn of mod.allFunctions) {
    const scope: LogScope = { graph, mod, tainted: new Set() };
    for (const [param, type] of Object.entries(fn.paramAnnotations)) if (classDeclaresSecret(graph, mod, type)) scope.tainted.add(param);
    // The one-time code a delivery helper is handed: `def send_reset_code(phone, code)`.
    if (fn.params.includes('code') && /(?:reset|verif|otp|login|send)\w*_code/i.test(fn.name)) scope.tainted.add('code');

    if (!isNotShipped(mod.file)) clientSays(mod, fn, emit);
    const isTask = decoratorNames(fn).some((d) => /^(?:shared_task|task)$/.test(d));
    const fetched = new Set<string>();
    const members = new Set<string>();
    const joined = new Map<string, number>();
    const assigned = new Map<string, PyAstNode>();
    const usesTar = Array.from(mod.imports.values()).some((i) => i.rawModule === 'tarfile');
    const cls = fn.className ? mod.classes.get(fn.className) : undefined;
    const loginRequired =
      decoratorNames(fn).includes('login_required') || !!cls?.bases.some((b) => /LoginRequiredMixin$/.test(b));
    // A project helper or decorator that looks at the user and refuses is the owner check, moved out of line.
    const checkedElsewhere = [...fn.decorators.map((d) => d.rawName), ...calledNames(fn.node)].some((name) => {
      const helper = resolvePythonCallable(graph, mod.file, name).fn;
      return !!helper && contains(helper.node, (n) => USER_REFERENCE.test(getDottedName(n) || '')) &&
        contains(helper.node, (n) => n._type === 'Raise' || (n._type === 'Call' && /(?:^|\.)abort$/.test(getDottedName((n as PyCall).func) || '')));
    });
    const unscoped = loginRequired && !checkedElsewhere && !contains(fn.node, (n) => USER_REFERENCE.test(getDottedName(n) || ''));
    const openView = fn.decorators.some((d) => d.rawName === 'permission_classes' && isAllowAny(d.callNode));
    const isArgument = (n: PyAstNode | null | undefined) => contains(n, (x) => x._type === 'Name' && fn.params.includes(getDottedName(x)!) && getDottedName(x) !== 'self');

    const messages = new Map<string, number>();
    walkPyAst(fn.node, (node) => {
      if (node !== fn.node && (node._type === 'FunctionDef' || node._type === 'AsyncFunctionDef')) return false;
      const line = node.lineno || fn.line;
      if (node._type === 'Assign' || node._type === 'AugAssign') {
        const a = node as unknown as { targets?: PyAstNode[]; target?: PyAstNode; value: PyAstNode };
        if (spellsPassword(a.value)) for (const t of a.targets ?? [a.target!]) messages.set(getDottedName(t) || '', line);
      } else if (node._type === 'Raise') {
        const exc = (node as unknown as { exc?: PyCall }).exc;
        for (const arg of exc?._type === 'Call' ? exc.args : []) {
          if (spellsPassword(arg)) emit(PASSWORD_IN_ERROR, line);
          else if (messages.has(getDottedName(arg) || '')) emit(PASSWORD_IN_ERROR, messages.get(getDottedName(arg)!)!);
        }
      }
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
        const table = mod.topLevelAssigns.get(iter)?.value;
        // `for user in USERS: print(user)` over a list of accounts written here.
        if (table?._type === 'List' && (table as PyListOrTuple).elts.some((e) => e._type === 'Dict' && (e as PyDict).keys.some((k) => secretName(extractConstString(k ?? undefined) || '')))) for (const n of extractTargetIdentifiers(loop.target)) scope.tainted.add(n);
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

        // The address of a page ends up in server logs, proxy logs and the browser history.
        if (/^(?:self\.)?request\.(?:args|GET|query_params)\.get$/.test(raw) && /^(?:password|passwd|pwd)$/i.test(extractConstString(call.args[0]) || '')) emit(PASSWORD_URL, line);

        // A command-line tool prints to the terminal of whoever runs it.
        if ((raw === 'print' && !/(?:^|\/)(?:[\w-]*scripts|cli|bin|tools)\//.test(mod.file)) || (LOG_METHOD.test(short) && /log/i.test(receiver))) {
          const logged = [...call.args, ...call.keywords.filter((k) => k.arg !== 'exc_info').map((k) => k.value)];
          // The whole Flask session holds the identity and any token kept in it.
          const session = (a: PyAstNode) => a._type === 'Name' && resolve(mod, getDottedName(a) || '') === 'flask.session';
          if (logged.some((a) => session(a) || leaksSecret(a, scope))) emit(LOGGED_SECRET, line);
          else if (personalFields([...logged, ...logged.map((a) => assigned.get(getDottedName(a) || '')).filter((a) => !!a)] as PyAstNode[]).size > 1) emit(LOGGED_PERSON, line);
        }
        // SHA-3 and BLAKE2 cannot be extended.
        if (/^hashlib\.(?:md5|sha1|sha224|sha256|sha512)$/.test(d) && call.args[0]?._type === 'BinOp') {
          const sum: PyAstNode[] = [];
          const spread = (n: PyAstNode) => { const { left, right } = n as unknown as { left: PyAstNode; right: PyAstNode }; if (n._type === 'BinOp' && (n as unknown as { op: string }).op === 'Add') { spread(left); spread(right); } else sum.push(n); };
          spread(call.args[0]);
          const secret = (n: PyAstNode) => /(?:^|[._])(?:key|secret(?:_key)?|(?:signing|hmac|api|private|server)_(?:key|secret))$/i.test((getDottedName(n) || '').replace(/\.encode\(\)$/, ''));
          // Key and salt together are a password being hashed.
          if (sum.length > 1 && secret(sum[0]) && !secret(sum[sum.length - 1]) && !sum.some((n) => /salt/i.test(getDottedName(n) || ''))) emit(KEYED_HASH, line);
        }
        if (/^(?:pickle|dill|cPickle)\.loads?$/.test(d)) {
          const data = call.args[0];
          // The folder uploads are kept in.
          if (short === 'load' && contains(fn.node, (n) => /(?:^|\/)(?:media|uploads?|user_?files)\//i.test(extractConstString(n) || ''))) emit(PICKLE_UPLOAD, line);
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
        // A search filter or a piece of SQL put together from an argument of this function.
        const passedIn = (n: PyAstNode | undefined): boolean => {
          const made = n?._type === 'Name' && !fn.params.includes(getDottedName(n)!) ? assigned.get(getDottedName(n)!) : n;
          return !!made && isArgument(made) && !contains(made, (x) => x._type === 'Call' && /escape|filter_format|quote|^(?:int|float|bool|len)$/.test(getDottedName((x as PyCall).func) || '')) &&
            !fn.params.some((p) => contains(made, (x) => getDottedName(x) === p) && settled(mod, fn, p));
        };
        const builds = (n: PyAstNode | undefined): boolean => {
          const made = n?._type === 'Name' ? assigned.get(getDottedName(n)!) : n;
          return !!made && (made._type === 'JoinedStr' || made._type === 'BinOp' || /^(?:format|replace)$/.test(made._type === 'Call' ? call0Attr(made) ?? '' : ''));
        };
        const directory = [...mod.imports.values()].find((i) => /^ldap3?(?:\.|$)/.test(i.rawModule))?.rawModule;
        if (directory && /^search(?:_s|_st|_ext|_ext_s)?$/.test(call0Attr(call) ?? '')) {
          const filter = getKeywordArg(call, 'filterstr') ?? getKeywordArg(call, 'search_filter') ?? call.args[directory.startsWith('ldap3') ? 1 : 2];
          if (builds(filter) && passedIn(filter) && !settledByCaller(graph, fn)) emit(LDAP, line);
        }
        if (/^(?:order_by|group_by|filter|where|having)$/.test(call0Attr(call) ?? '')) for (const arg of call.args) {
          const piece = arg._type === 'Call' && /^sqlalchemy(?:\.\w+)*\.(?:text|literal_column)$/.test(resolve(mod, getDottedName((arg as PyCall).func) || '')) ? (arg as PyCall).args[0] : undefined;
          if (piece && passedIn(piece) && !settledByCaller(graph, fn)) emit(SQL_PIECE, arg.lineno || line);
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
      if (/\.extractall$/.test(raw) && !fromZip(mod, raw, node.lineno || 1) && !getKeywordArg(call, 'filter') && !getKeywordArg(call, 'members') && !membersChecked(mod, node.lineno || 1) && Array.from(mod.imports.values()).some((i) => i.rawModule === 'tarfile' || i.importedName === 'tarfile')) {
        emit(UNSAFE_EXTRACT, node.lineno || 1);
      }
    }
    return;
  });
}

const CALLER_CHECK = /auth|token|current_?user|request\.(?:user|headers|cookies)|g\.user|session\[|session\.get|login|verify|require|perm|secur|admin|principal|identity|credential|api_?key/i;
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
  // Every GraphQL resolver is reachable by any client unless it checks the caller itself.
  if (Array.from(mod.imports.values()).some((i) => /^(?:graphene|strawberry|ariadne)/.test(i.rawModule))) {
    for (const fn of mod.allFunctions) {
      if (!fn.params.includes('info') || !/^(?:mutate|resolve_)/.test(fn.name)) continue;
      if (fn.decorators.some((d) => CALLER_CHECK.test(d.rawName)) || contains(fn.node, (n) => CALLER_CHECK.test(getDottedName(n) || ''))) continue;
      // `row = q.first(); q.delete(); return row` consumes the record it serves (read once).
      const fetched = new Set<string>();
      let consumes = false;
      walkPyAst(fn.node, (n) => {
        const a = n as unknown as { targets?: PyAstNode[]; value?: PyAstNode };
        if (n._type === 'Assign' && a.value?._type === 'Call' && /\.(?:first|one|get)$/.test(getDottedName((a.value as PyCall).func) || '')) {
          for (const t of a.targets!) fetched.add(getDottedName(t) || '');
        } else if (n._type === 'Return' && a.value && fetched.has(getDottedName(a.value) || '')) consumes = true;
      });
      if (consumes) continue;
      walkPyAst(fn.node, (n) => {
        if (n._type === 'Call' && /\.query\b.*\.delete$/.test(getDottedName((n as PyCall).func) || '')) emit(OPEN_ACCESS, n.lineno || fn.line);
      });
    }
  }
  for (const route of graph.routes) {
    const fn = route.handlerFunction;
    if (!fn || route.serviceOnly || route.file !== mod.file || (route.framework !== 'Flask' && route.framework !== 'FastAPI')) continue;
    const reset = route.methods.includes('POST') && /\/reset\/?$/.test(route.path);
    if (!route.methods.includes('DELETE') && !/\/admin\b/.test(route.path) && !reset) continue;
    if (route.authMarkers.length || route.hasUnresolvedAuthHelper || route.dependencyCallables.some((d) => AUTH_HINT.test(d.name)) || narrowedParams(graph, fn).length) continue;
    // A `username` parameter names the record to delete; it does not identify the caller.
    if (fn.decorators.length > 1 || fn.params.some((p) => CALLER_CHECK.test(`${p} ${fn.paramAnnotations[p] || ''}`))) continue;
    if (contains(fn.node, (n) => CALLER_CHECK.test(getDottedName(n) || '')) || reported(fn.line, fn.endLine)) continue;
    const destructive = reset ? /(?:^|\.)(?:rmtree|drop|drop_all|drop_database|drop_collection)$/ : /\.(?:delete|delete_one|delete_many|drop|remove_all|purge|destroy)$/;
    walkPyAst(fn.node, (n) => {
      if (n._type === 'Call' && destructive.test(getDottedName((n as PyCall).func) || '')) {
        // The route decorator itself is `app.delete(...)`; only the body counts.
        if ((n.lineno || 0) >= fn.line) emit(OPEN_ACCESS, n.lineno || fn.line);
      }
    });
  }
}
