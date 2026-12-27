/**
 * Phase 9 — Python Project Module Graph, Symbol Index & Framework Route Discovery.
 *
 * Builds an AST-backed, cross-file symbol and import graph for Python 3 projects:
 *  - Absolute & relative imports, package directories, `__init__.py` re-exports,
 *    aliased imports, star imports, and constant `importlib.import_module()` calls.
 *  - Functions, async functions, classes, methods, nested functions, decorators,
 *    constants, and factory functions.
 *  - Framework-aware route, middleware, dependency-injection, and auth extraction
 *    for Flask, Django (including DRF), FastAPI, and general Python backends.
 */

import type { DetectedRoute } from '../../../shared/types';
import {
  extractAllArgNames,
  extractConstString,
  getAttributeChain,
  getDottedName,
  getKeywordArg,
  walkPyAst,
  type ParsedPythonFile,
  type PyAssign,
  type PyAnnAssign,
  type PyAstNode,
  type PyCall,
  type PyClassDef,
  type PyFunctionDef,
  type PyImport,
  type PyImportFrom,
  type PyListOrTuple,
  type PyName,
  type PySubscript,
} from './pythonAstParser';

// ── Known stdlib & common third-party top-level packages (never counted as unresolved local modules)

const KNOWN_EXTERNAL_PACKAGES = new Set([
  // Python 3 stdlib
  'abc', 'aifc', 'argparse', 'array', 'ast', 'asynchat', 'asyncio', 'asyncore', 'atexit',
  'base64', 'bdb', 'binascii', 'bisect', 'builtins', 'bz2', 'calendar', 'cgi', 'cgitb',
  'chunk', 'cmath', 'cmd', 'code', 'codecs', 'codeop', 'collections', 'colorsys', 'compileall',
  'concurrent', 'configparser', 'contextlib', 'contextvars', 'copy', 'copyreg', 'cProfile',
  'crypt', 'csv', 'ctypes', 'curses', 'dataclasses', 'datetime', 'dbm', 'decimal', 'difflib',
  'dis', 'distutils', 'doctest', 'email', 'encodings', 'enum', 'errno', 'faulthandler', 'fcntl',
  'filecmp', 'fileinput', 'fnmatch', 'fractions', 'ftplib', 'functools', 'gc', 'getopt',
  'getpass', 'gettext', 'glob', 'graphlib', 'grp', 'gzip', 'hashlib', 'heapq', 'hmac', 'html',
  'http', 'imaplib', 'imghdr', 'imp', 'importlib', 'inspect', 'io', 'ipaddress', 'itertools',
  'json', 'keyword', 'lib2to3', 'linecache', 'locale', 'logging', 'lzma', 'mailbox', 'mailcap',
  'marshal', 'math', 'mimetypes', 'mmap', 'modulefinder', 'multiprocessing', 'netrc', 'nis',
  'nntplib', 'numbers', 'operator', 'optparse', 'os', 'ossaudiodev', 'pathlib', 'pdb', 'pickle',
  'pickletools', 'pipes', 'pkgutil', 'platform', 'plistlib', 'poplib', 'posix', 'posixpath',
  'pprint', 'profile', 'pstats', 'pty', 'pwd', 'py_compile', 'pyclbr', 'pydoc', 'queue',
  'quopri', 'random', 're', 'readline', 'reprlib', 'resource', 'rlcompleter', 'runpy', 'sched',
  'secrets', 'select', 'selectors', 'shelve', 'shlex', 'shutil', 'signal', 'site', 'smtpd',
  'smtplib', 'sndhdr', 'socket', 'socketserver', 'spwd', 'sqlite3', 'ssl', 'stat', 'statistics',
  'string', 'stringprep', 'struct', 'subprocess', 'sunau', 'symtable', 'sys', 'sysconfig',
  'syslog', 'tabnanny', 'tarfile', 'telnetlib', 'tempfile', 'termios', 'test', 'textwrap',
  'threading', 'time', 'timeit', 'tkinter', 'token', 'tokenize', 'tomllib', 'trace',
  'traceback', 'tracemalloc', 'tty', 'turtle', 'turtledemo', 'types', 'typing', 'typing_extensions',
  'unicodedata', 'unittest', 'urllib', 'uu', 'uuid', 'venv', 'warnings', 'wave', 'weakref',
  'webbrowser', 'winreg', 'winsound', 'wsgiref', 'xdrlib', 'xml', 'xmlrpc', 'zipapp', 'zipfile',
  'zipimport', 'zlib', 'zoneinfo', '__future__',
  // Common third-party ecosystem packages
  'flask', 'flask_login', 'flask_cors', 'flask_sqlalchemy', 'flask_wtf', 'flask_jwt_extended',
  'flask_restful', 'flask_migrate', 'flask_bcrypt', 'flask_limiter', 'flask_caching',
  'werkzeug', 'jinja2', 'markupsafe', 'itsdangerous', 'click', 'blinker',
  'django', 'rest_framework', 'rest_framework_simplejwt', 'corsheaders', 'django_filters',
  'drf_yasg', 'drf_spectacular', 'allauth', 'channels', 'celery', 'whitenoise', 'environ',
  'fastapi', 'starlette', 'pydantic', 'pydantic_settings', 'uvicorn', 'gunicorn', 'hypercorn',
  'sqlalchemy', 'alembic', 'sqlmodel', 'psycopg2', 'psycopg', 'asyncpg', 'pymysql', 'mysql',
  'MySQLdb', 'pymongo', 'motor', 'mongoengine', 'beanie', 'bson', 'redis', 'peewee', 'tortoise',
  'requests', 'httpx', 'aiohttp', 'urllib3', 'certifi', 'botocore', 'boto3', 'stripe',
  'yaml', 'ruamel', 'toml', 'tomli', 'dotenv', 'decouple', 'dynaconf', 'hydra', 'omegaconf',
  'jwt', 'jose', 'authlib', 'oauthlib', 'passlib', 'bcrypt', 'argon2', 'cryptography', 'nacl',
  'pytest', 'unittest', 'mock', 'hypothesis', 'faker', 'factory', 'freezegun',
  'numpy', 'pandas', 'scipy', 'sklearn', 'torch', 'tensorflow', 'PIL', 'pillow', 'cv2',
  'bs4', 'lxml', 'defusedxml', 'bleach', 'nh3', 'validators', 'marshmallow', 'cerberus',
  'aiofiles', 'orjson', 'ujson', 'msgpack', 'protobuf', 'grpc', 'sentry_sdk', 'structlog',
  'loguru', 'rich', 'typer', 'attrs', 'cattrs', 'dateutil', 'pytz', 'babel', 'markdown',
  'six', 'setuptools', 'pkg_resources', 'packaging', 'wheel', 'pip',
]);

// ── Exported Graph Types ────────────────────────────────────────────────────

export type PythonFrameworkKind = 'Flask' | 'Django' | 'FastAPI' | 'General Python';

export interface PyImportBinding {
  localName: string;
  /** Original imported module string (e.g., 'app.services.cmd' or 'flask') */
  rawModule: string;
  /** Imported symbol name when using `from X import Y` (or '*' for star import) */
  importedName?: string;
  /** Resolved local file path if this import resolves inside the scanned project */
  resolvedFile?: string;
  /** Resolved target symbol name after following `__init__.py` re-exports */
  resolvedSymbol?: string;
  isRelative: boolean;
  isLocalCandidate: boolean;
  isExternal: boolean;
  line: number;
}

export interface PyDecoratorInfo {
  rawName: string;
  dottedName: string;
  callNode?: PyCall;
  node: PyAstNode;
  line: number;
}

export interface PyFunctionSymbol {
  id: string;
  name: string;
  qualifiedName: string;
  file: string;
  className?: string;
  parentFunction?: string;
  isAsync: boolean;
  params: string[];
  paramAnnotations: Record<string, string>;
  paramDefaults: Record<string, PyAstNode>;
  decorators: PyDecoratorInfo[];
  node: PyFunctionDef;
  line: number;
  endLine: number;
}

export interface PyClassSymbol {
  id: string;
  name: string;
  file: string;
  bases: string[];
  decorators: PyDecoratorInfo[];
  methods: Map<string, PyFunctionSymbol>;
  classAttributes: Map<string, PyAstNode>;
  node: PyClassDef;
  line: number;
  endLine: number;
}

export interface PyRouteRecord {
  framework: PythonFrameworkKind;
  methods: string[];
  path: string;
  pathParams: string[];
  file: string;
  line: number;
  handlerName: string;
  handlerFile: string;
  handlerFunction?: PyFunctionSymbol;
  handlerClass?: PyClassSymbol;
  decorators: PyDecoratorInfo[];
  /** FastAPI Depends()/Security() callables (router + route + param level) */
  dependencyCallables: { name: string; resolved?: PyFunctionSymbol; line: number; file: string }[];
  /** Django/Flask auth decorator or CBV mixin names attached to this route */
  authMarkers: string[];
  /** Parameters the framework fills in from a dependency; the client cannot choose them. */
  injectedParams?: string[];
  /** Injected parameters that hold who is calling. */
  callerParams?: string[];
  /** Behind an application-wide shared secret: the caller is another service, never a user. */
  serviceOnly?: boolean;
  /** Prefix from Blueprint / APIRouter / Django include() */
  prefix?: string;
  /** True when a route-level auth decorator/dependency could not be resolved to a known pattern or local symbol */
  hasUnresolvedAuthHelper: boolean;
  unresolvedAuthHelperNames: string[];
  /** Declared in an API description, so every parameter is bound from the request. */
  allParamsAreInput?: boolean;
}

export interface PyModuleInfo {
  file: string;
  moduleNames: string[];
  parsed: ParsedPythonFile;
  imports: Map<string, PyImportBinding>;
  starImports: PyImportBinding[];
  functions: Map<string, PyFunctionSymbol>;
  classes: Map<string, PyClassSymbol>;
  /** All functions including nested functions and methods */
  allFunctions: PyFunctionSymbol[];
  /** Top-level constant/variable assignments (name -> value node + line) */
  topLevelAssigns: Map<string, { value: PyAstNode; line: number }>;
  /** Variable -> Blueprint/APIRouter/Flask/FastAPI metadata */
  routerInstances: Map<string, { kind: 'Flask' | 'Blueprint' | 'FastAPI' | 'APIRouter'; prefix: string; dependencies: string[]; line: number }>;
  /** Variable -> ClassName instantiation hints at module scope (e.g. svc = InvoiceService()) */
  instanceTypes: Map<string, string>;
}

export interface PythonProjectGraph {
  modules: Map<string, PyModuleInfo>;
  moduleNameToFile: Map<string, string>;
  allFunctionsById: Map<string, PyFunctionSymbol>;
  routes: PyRouteRecord[];
  detectedRoutes: DetectedRoute[];
  detectedFrameworks: { name: string; layer: 'backend' | 'fullstack'; version?: string }[];
  detectedDatabases: { name: string; evidence: string }[];
  detectedAuthMechanisms: string[];
  modulesResolved: number;
  modulesUnresolved: number;
  unresolvedImportDetails: { file: string; line: number; specifier: string }[];
  dynamicImportsUnresolved: number;
  functionsIndexed: number;
  indexingMs: number;
}

// ── Module Path & Import Resolution Helpers ─────────────────────────────────

function normalizePath(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\.\//, '');
}

function computeCandidateModuleNames(filePath: string): string[] {
  const norm = normalizePath(filePath);
  if (!norm.endsWith('.py')) return [];
  const noExt = norm.slice(0, -3);
  const parts = noExt.split('/');
  const isInit = parts[parts.length - 1] === '__init__';
  const modParts = isInit ? parts.slice(0, -1) : parts;
  if (modParts.length === 0) return [];

  const names = new Set<string>();
  names.add(modParts.join('.'));

  // Support common Python source root layouts: src/, backend/, server/, app/
  const commonRoots = new Set(['src', 'backend', 'server', 'python', 'py', 'lib']);
  if (modParts.length > 1 && commonRoots.has(modParts[0])) {
    names.add(modParts.slice(1).join('.'));
  }

  // Also index suffix under multi-level project prefixes (e.g. demo_app/src/pkg/mod.py)
  const srcIdx = modParts.indexOf('src');
  if (srcIdx >= 0 && srcIdx < modParts.length - 1) {
    names.add(modParts.slice(srcIdx + 1).join('.'));
  }

  return Array.from(names);
}

function resolveRelativeModule(currentFile: string, level: number, moduleName: string | null | undefined): string[] {
  const norm = normalizePath(currentFile);
  const parts = norm.split('/');
  // Remove filename; for level=1, stay in current dir; for level=2, go up 1 dir, etc.
  const dirParts = parts.slice(0, -1);
  const upCount = Math.max(0, level - 1);
  if (upCount > dirParts.length) return [];
  const baseDir = dirParts.slice(0, dirParts.length - upCount);
  const modParts = moduleName ? moduleName.split('.').filter(Boolean) : [];
  const combined = [...baseDir, ...modParts];
  if (combined.length === 0) return [];

  const candidates: string[] = [];
  const relPath = combined.join('/');
  candidates.push(`${relPath}.py`);
  candidates.push(`${relPath}/__init__.py`);
  return candidates;
}

function extractDecoratorInfo(dec: PyAstNode): PyDecoratorInfo {
  const line = dec.lineno || 1;
  if (dec._type === 'Call') {
    const call = dec as PyCall;
    const dotted = getDottedName(call.func) || 'unknown_decorator';
    return {
      rawName: dotted.split('.').pop() || dotted,
      dottedName: dotted,
      callNode: call,
      node: dec,
      line,
    };
  }
  const dotted = getDottedName(dec) || 'unknown_decorator';
  return {
    rawName: dotted.split('.').pop() || dotted,
    dottedName: dotted,
    node: dec,
    line,
  };
}

function extractParamAnnotationsAndDefaults(fn: PyFunctionDef): {
  params: string[];
  annotations: Record<string, string>;
  defaults: Record<string, PyAstNode>;
} {
  const params = extractAllArgNames(fn.args);
  const annotations: Record<string, string> = {};
  const defaults: Record<string, PyAstNode> = {};

  const positional = [...(fn.args.posonlyargs || []), ...(fn.args.args || [])];
  for (const a of positional) {
    if (a.annotation) {
      const annName = getDottedName(a.annotation) || (a.annotation._type === 'Subscript' ? getDottedName((a.annotation as PySubscript).value) : null);
      if (annName) annotations[a.arg] = annName;
    }
  }
  for (const a of fn.args.kwonlyargs || []) {
    if (a.annotation) {
      const annName = getDottedName(a.annotation) || (a.annotation._type === 'Subscript' ? getDottedName((a.annotation as PySubscript).value) : null);
      if (annName) annotations[a.arg] = annName;
    }
  }

  const posDefaults = fn.args.defaults || [];
  const offset = positional.length - posDefaults.length;
  for (let i = 0; i < posDefaults.length; i++) {
    const arg = positional[offset + i];
    if (arg) defaults[arg.arg] = posDefaults[i];
  }
  const kwDefaults = fn.args.kw_defaults || [];
  const kwArgs = fn.args.kwonlyargs || [];
  for (let i = 0; i < kwArgs.length; i++) {
    const d = kwDefaults[i];
    if (d) defaults[kwArgs[i].arg] = d;
  }

  return { params, annotations, defaults };
}

function extractPathParams(routePath: string): string[] {
  const params = new Set<string>();
  // Flask / Django: <int:invoice_id> or <invoice_id>
  for (const m of routePath.matchAll(/<(?:[a-zA-Z_][a-zA-Z0-9_]*:)?([a-zA-Z_][a-zA-Z0-9_]*)>/g)) {
    params.add(m[1]);
  }
  // Django regex: (?P<invoice_id>...)
  for (const m of routePath.matchAll(/\(\?P<([a-zA-Z_][a-zA-Z0-9_]*)>/g)) {
    params.add(m[1]);
  }
  // FastAPI: {invoice_id} or {invoice_id:path}
  for (const m of routePath.matchAll(/\{([a-zA-Z_][a-zA-Z0-9_]*)(?::[^}]+)?\}/g)) {
    params.add(m[1]);
  }
  return Array.from(params);
}

function extractDependsNamesFromNode(node: PyAstNode | null | undefined): { name: string; line: number }[] {
  const out: { name: string; line: number }[] = [];
  if (!node) return out;
  walkPyAst(node, (n) => {
    if (n._type === 'Call') {
      const call = n as PyCall;
      const dotted = getDottedName(call.func) || '';
      const short = dotted.split('.').pop() || '';
      if ((short === 'Depends' || short === 'Security') && call.args.length > 0) {
        // `Depends(RequirePermission('x'))`: the factory names what is checked.
        const target = call.args[0]._type === 'Call' ? (call.args[0] as PyCall).func : call.args[0];
        const depName = getDottedName(target);
        if (depName) {
          out.push({ name: depName, line: call.lineno || 1 });
        }
      }
    }
  });
  return out;
}

/** As above, following names: `AdminDep = Annotated[User, Depends(require_admin)]`, `SignedIn = Depends(verify)`, in whichever module they are set. */
function collectDependencies(modules: Map<string, PyModuleInfo>, file: string, node: PyAstNode | null | undefined, depth = 0): { name: string; line: number; file: string }[] {
  const out = extractDependsNamesFromNode(node).map((d) => ({ ...d, file }));
  if (!node || depth > 3) return out;
  walkPyAst(node, (n) => {
    // What a dependency depends on is its own business.
    if (n._type === 'Call') return false;
    const name = n._type === 'Name' || n._type === 'Attribute' ? getDottedName(n) : null;
    if (!name) return;
    const parts = name.split('.');
    const imp = modules.get(file)?.imports.get(parts[0]);
    const at = imp?.resolvedFile ?? file;
    const symbol = parts.length > 1 ? parts[parts.length - 1] : imp?.resolvedSymbol || imp?.importedName || name;
    if (parts.length > 1 && !imp) return false;
    const value = modules.get(at)?.topLevelAssigns.get(symbol)?.value;
    if (value && value !== node) for (const d of collectDependencies(modules, at, value, depth + 1)) out.push({ ...d, line: n.lineno || d.line });
    return false;
  });
  return out;
}

/** A dependency that yields the caller, as opposed to a database session, a service or a setting. */
export const CALLER_DEPENDENCY = /user|auth|principal|actor|identity|admin|caller|login|jwt|claims|permission|role|member|account|tenant|api_?key|(?:^|\.)(?:require|verify|current)/i;
export const TOOL_DEPENDENCY = /(?:^|_|\.)db|database|session$|service|repo|client|settings|config|manager|factory|limit/i;

const APP_INSTANCE = /\b(?:FastAPI|Flask|Starlette)\s*\(/;

/** Application-wide middleware applies to the routes of its own application, not to a sibling service in the same repository. */
export function appCovers(modules: Map<string, PyModuleInfo>, appFile: string, routeFile: string): boolean {
  const shared = (other: string) => {
    const a = normalizePath(other).split('/').slice(0, -1);
    const b = normalizePath(routeFile).split('/').slice(0, -1);
    const end = a.findIndex((part, i) => part !== b[i]);
    return end < 0 ? a.length : end;
  };
  const mine = shared(appFile);
  return ![...modules.values()].some((m) => m.file !== appFile && !/(?:^|\/)tests?\//.test(m.file) && APP_INSTANCE.test(m.parsed.content) && shared(m.file) > mine);
}

/** Classes added with `app.add_middleware(X)`, with their source. */
export function appMiddleware(modules: Map<string, PyModuleInfo>): { appFile: string; cls: PyClassSymbol; text: string }[] {
  const out: { appFile: string; cls: PyClassSymbol; text: string }[] = [];
  for (const mod of modules.values()) {
    if (!mod.parsed.ok || !mod.parsed.ast || !/\.add_middleware\(/.test(mod.parsed.content)) continue;
    walkPyAst(mod.parsed.ast, (n) => {
      if (n._type !== 'Call' || !/\.add_middleware$/.test(getDottedName((n as PyCall).func) || '')) return;
      const name = getDottedName((n as PyCall).args[0]) || '';
      const imp = mod.imports.get(name);
      const home = modules.get(imp?.resolvedFile ?? mod.file);
      const cls = home?.classes.get(imp?.resolvedSymbol || imp?.importedName || name);
      if (home && cls) out.push({ appFile: mod.file, cls, text: home.parsed.lines.slice(cls.line - 1, cls.endLine).join('\n').replace(/("""|''')[\s\S]*?\1/g, '') });
    });
  }
  return out;
}

function joinUrlPath(prefix: string | undefined, suffix: string): string {
  if (!prefix) return suffix || '/';
  const a = prefix.endsWith('/') ? prefix.slice(0, -1) : prefix;
  const b = suffix.startsWith('/') ? suffix : `/${suffix}`;
  return `${a}${b}` || '/';
}

// ── Known Auth Decorator & Mixin Classifiers ────────────────────────────────

const KNOWN_AUTH_DECORATORS = new Set([
  'login_required',
  'permission_required',
  'user_passes_test',
  'staff_member_required',
  'jwt_required',
  'auth_required',
  'roles_required',
  'roles_accepted',
  'requires_auth',
  'require_auth',
  'require_login',
  'require_role',
  'require_admin',
  'require_permission',
  'require_ownership',
  'require_owner',
  'authenticated',
  'token_required',
  'api_key_required',
  'permission_classes',
  'authentication_classes',
  'admin_required',
  'superuser_required',
]);

const KNOWN_AUTH_MIXINS = new Set([
  'LoginRequiredMixin',
  'PermissionRequiredMixin',
  'UserPassesTestMixin',
  'AccessMixin',
  'IsAuthenticated',
  'IsAdminUser',
  'IsAuthenticatedOrReadOnly',
  'DjangoModelPermissions',
  'DjangoObjectPermissions',
]);

const NON_AUTH_DECORATORS = new Set([
  'route', 'get', 'post', 'put', 'patch', 'delete', 'options', 'head', 'websocket',
  'api_view', 'csrf_exempt', 'csrf_protect', 'require_http_methods', 'require_GET', 'require_POST',
  'staticmethod', 'classmethod', 'property', 'lru_cache', 'cache', 'cached_property', 'wraps',
  'dataclass', 'abstractmethod', 'override', 'overload', 'contextmanager', 'asynccontextmanager',
  'before_request', 'after_request', 'errorhandler', 'teardown_request', 'app_context',
  'transaction.atomic', 'atomic', 'action', 'receiver', 'shared_task', 'task',
]);

// ── Main Graph Builder ──────────────────────────────────────────────────────

export function buildPythonProjectGraph(
  parsedFiles: ParsedPythonFile[],
  otherFiles: { path: string; content: string }[] = [],
): PythonProjectGraph {
  const start = Date.now();
  const modules = new Map<string, PyModuleInfo>();
  const moduleNameToFile = new Map<string, string>();
  const filePathLookup = new Map<string, string>();
  const allFunctionsById = new Map<string, PyFunctionSymbol>();

  // Pass 1: Register files & candidate module names
  for (const pf of parsedFiles) {
    const norm = normalizePath(pf.path);
    filePathLookup.set(norm, norm);
    const modNames = computeCandidateModuleNames(norm);
    for (const mn of modNames) {
      if (!moduleNameToFile.has(mn)) {
        moduleNameToFile.set(mn, norm);
      }
    }

    const modInfo: PyModuleInfo = {
      file: norm,
      moduleNames: modNames,
      parsed: pf,
      imports: new Map(),
      starImports: [],
      functions: new Map(),
      classes: new Map(),
      allFunctions: [],
      topLevelAssigns: new Map(),
      routerInstances: new Map(),
      instanceTypes: new Map(),
    };
    modules.set(norm, modInfo);
  }

  let functionsIndexed = 0;
  let dynamicImportsUnresolved = 0;

  // Pass 2: Extract symbols, imports, top-level assignments, router/app instances
  for (const [file, mod] of modules.entries()) {
    if (!mod.parsed.ok || !mod.parsed.ast) continue;
    const body = mod.parsed.ast.body || [];

    const registerFunction = (
      fnNode: PyFunctionDef,
      className?: string,
      parentFn?: string,
    ): PyFunctionSymbol => {
      const qual = className
        ? `${className}.${fnNode.name}`
        : parentFn
          ? `${parentFn}.${fnNode.name}`
          : fnNode.name;
      const id = `${file}::${qual}@${fnNode.lineno || 1}`;
      const { params, annotations, defaults } = extractParamAnnotationsAndDefaults(fnNode);
      const sym: PyFunctionSymbol = {
        id,
        name: fnNode.name,
        qualifiedName: qual,
        file,
        className,
        parentFunction: parentFn,
        isAsync: fnNode._type === 'AsyncFunctionDef',
        params,
        paramAnnotations: annotations,
        paramDefaults: defaults,
        decorators: (fnNode.decorator_list || []).map(extractDecoratorInfo),
        node: fnNode,
        line: fnNode.lineno || 1,
        endLine: fnNode.end_lineno || fnNode.lineno || 1,
      };
      mod.allFunctions.push(sym);
      allFunctionsById.set(id, sym);
      functionsIndexed++;

      // Index nested functions inside this function body
      for (const stmt of fnNode.body || []) {
        if (stmt._type === 'FunctionDef' || stmt._type === 'AsyncFunctionDef') {
          registerFunction(stmt as PyFunctionDef, className, qual);
        }
      }
      return sym;
    };

    // `sys.path` usually holds a parent of the importing file (`app/`), not the repository root.
    const lookup = (name: string): string | undefined => {
      const exact = moduleNameToFile.get(name);
      if (exact || !name || KNOWN_EXTERNAL_PACKAGES.has(name.split('.')[0])) return exact;
      const rel = name.replace(/\./g, '/');
      const dirs = file.split('/').slice(0, -1);
      for (let i = dirs.length; i > 0; i--) {
        const base = `${dirs.slice(0, i).join('/')}/${rel}`;
        const hit = [`${base}.py`, `${base}/__init__.py`].find((c) => filePathLookup.has(c));
        if (hit) return hit;
      }
      return undefined;
    };

    // Imports inside functions and `try:` blocks bind names too; top-level ones win.
    const nestedImports: PyAstNode[] = [];
    walkPyAst(mod.parsed.ast, (n) => {
      if ((n._type === 'Import' || n._type === 'ImportFrom') && !body.includes(n)) nestedImports.push(n);
    });

    const registerLambda = (name: PyAstNode, value: PyAstNode) => {
      if (name._type !== 'Name' || value._type !== 'Lambda') return;
      const lambda = value as unknown as { args: PyFunctionDef['args']; body: PyAstNode; lineno?: number };
      const id = (name as PyName).id;
      mod.functions.set(id, registerFunction({
        _type: 'FunctionDef', name: id, args: lambda.args, decorator_list: [], lineno: lambda.lineno, end_lineno: lambda.lineno,
        body: [{ _type: 'Return', value: lambda.body, lineno: lambda.lineno }],
      } as unknown as PyFunctionDef));
    };

    for (const stmt of [...nestedImports, ...body]) {
      if (stmt._type === 'Import') {
        const imp = stmt as PyImport;
        for (const alias of imp.names || []) {
          const localName = alias.asname || alias.name.split('.')[0];
          const topPkg = alias.name.split('.')[0];
          const resolved = lookup(alias.name) || lookup(topPkg);
          const isExternal = !resolved && KNOWN_EXTERNAL_PACKAGES.has(topPkg);
          mod.imports.set(localName, {
            localName,
            rawModule: alias.name,
            resolvedFile: resolved,
            isRelative: false,
            isLocalCandidate: !isExternal,
            isExternal,
            line: imp.lineno || 1,
          });
          // Also bind full dotted name if different from localName
          if (!alias.asname && alias.name.includes('.')) {
            mod.imports.set(alias.name, {
              localName: alias.name,
              rawModule: alias.name,
              resolvedFile: resolved,
              isRelative: false,
              isLocalCandidate: !isExternal,
              isExternal,
              line: imp.lineno || 1,
            });
          }
        }
      } else if (stmt._type === 'ImportFrom') {
        const imp = stmt as PyImportFrom;
        const level = imp.level || 0;
        const rawMod = imp.module || '';
        let resolvedFile: string | undefined;

        if (level > 0) {
          const relCandidates = resolveRelativeModule(file, level, rawMod);
          for (const cand of relCandidates) {
            if (filePathLookup.has(cand)) {
              resolvedFile = cand;
              break;
            }
          }
        } else if (rawMod) {
          resolvedFile = lookup(rawMod);
        }

        const topPkg = rawMod.split('.')[0];
        const isExternal = level === 0 && !resolvedFile && KNOWN_EXTERNAL_PACKAGES.has(topPkg);

        for (const alias of imp.names || []) {
          if (alias.name === '*') {
            mod.starImports.push({
              localName: '*',
              rawModule: rawMod || '.'.repeat(level),
              importedName: '*',
              resolvedFile,
              isRelative: level > 0,
              isLocalCandidate: !isExternal,
              isExternal,
              line: imp.lineno || 1,
            });
            continue;
          }
          const localName = alias.asname || alias.name;
          // Handle `from pkg import submod` where submod is itself a local module file
          let symResolvedFile = resolvedFile;
          if (!symResolvedFile && level === 0 && rawMod) {
            symResolvedFile = lookup(`${rawMod}.${alias.name}`);
          } else if (!symResolvedFile && level > 0) {
            const relSub = resolveRelativeModule(file, level, rawMod ? `${rawMod}.${alias.name}` : alias.name);
            for (const cand of relSub) {
              if (filePathLookup.has(cand)) {
                symResolvedFile = cand;
                break;
              }
            }
          } else if (symResolvedFile && symResolvedFile.endsWith('/__init__.py')) {
            // Check if `from pkg import submod` targets a sibling file `pkg/submod.py`
            const pkgDir = symResolvedFile.slice(0, -'/__init__.py'.length);
            const subFile = `${pkgDir}/${alias.name}.py`;
            const subPkg = `${pkgDir}/${alias.name}/__init__.py`;
            if (filePathLookup.has(subFile)) {
              symResolvedFile = subFile;
            } else if (filePathLookup.has(subPkg)) {
              symResolvedFile = subPkg;
            }
          }

          mod.imports.set(localName, {
            localName,
            rawModule: rawMod || '.'.repeat(level),
            importedName: alias.name,
            resolvedFile: symResolvedFile,
            isRelative: level > 0,
            isLocalCandidate: !isExternal,
            isExternal,
            line: imp.lineno || 1,
          });
        }
      } else if (stmt._type === 'FunctionDef' || stmt._type === 'AsyncFunctionDef') {
        const sym = registerFunction(stmt as PyFunctionDef);
        mod.functions.set(sym.name, sym);
      } else if (stmt._type === 'ClassDef') {
        const cls = stmt as PyClassDef;
        const bases = (cls.bases || []).map((b) => getDottedName(b) || '').filter(Boolean);
        const methods = new Map<string, PyFunctionSymbol>();
        const classAttributes = new Map<string, PyAstNode>();
        for (const item of cls.body || []) {
          if (item._type === 'FunctionDef' || item._type === 'AsyncFunctionDef') {
            const m = registerFunction(item as PyFunctionDef, cls.name);
            methods.set(m.name, m);
          } else if (item._type === 'Assign') {
            const a = item as PyAssign;
            for (const t of a.targets || []) {
              if (t._type === 'Name') {
                classAttributes.set((t as PyName).id, a.value);
              }
            }
          } else if (item._type === 'AnnAssign') {
            const aa = item as PyAnnAssign;
            if (aa.target._type === 'Name' && aa.value) {
              classAttributes.set((aa.target as PyName).id, aa.value);
            }
          }
        }
        mod.classes.set(cls.name, {
          id: `${file}::class:${cls.name}@${cls.lineno || 1}`,
          name: cls.name,
          file,
          bases,
          decorators: (cls.decorator_list || []).map(extractDecoratorInfo),
          methods,
          classAttributes,
          node: cls,
          line: cls.lineno || 1,
          endLine: cls.end_lineno || cls.lineno || 1,
        });
      } else if (stmt._type === 'Assign') {
        const a = stmt as PyAssign;
        for (const t of a.targets || []) {
          if (t._type === 'Name') {
            const varName = (t as PyName).id;
            mod.topLevelAssigns.set(varName, { value: a.value, line: a.lineno || 1 });
            inspectRouterOrInstanceAssign(mod, varName, a.value, a.lineno || 1);
            registerLambda(t, a.value);
          } else if (t._type === 'Tuple' && a.value._type === 'Tuple') {
            const values = (a.value as PyListOrTuple).elts;
            (t as PyListOrTuple).elts.forEach((element, i) => registerLambda(element, values[i]));
          }
        }
      } else if (stmt._type === 'AnnAssign') {
        const aa = stmt as PyAnnAssign;
        if (aa.target._type === 'Name' && aa.value) {
          const varName = (aa.target as PyName).id;
          mod.topLevelAssigns.set(varName, { value: aa.value, line: aa.lineno || 1 });
          inspectRouterOrInstanceAssign(mod, varName, aa.value, aa.lineno || 1);
        }
      }
    }

    // Detect `importlib.import_module(...)` calls anywhere in the module
    walkPyAst(mod.parsed.ast, (node) => {
      if (node._type === 'Call') {
        const call = node as PyCall;
        const dotted = getDottedName(call.func) || '';
        if (dotted === 'importlib.import_module' || dotted === 'import_module' || dotted === '__import__') {
          const arg0 = call.args[0];
          const lit = extractConstString(arg0);
          if (lit) {
            const resolved = moduleNameToFile.get(lit);
            const topPkg = lit.split('.')[0];
            if (!resolved && !KNOWN_EXTERNAL_PACKAGES.has(topPkg)) {
              dynamicImportsUnresolved++;
            }
          } else {
            dynamicImportsUnresolved++;
          }
        }
      }
    });
  }

  // Pass 3: Resolve `__init__.py` re-exports & compute import resolution metrics
  let modulesResolved = 0;
  let modulesUnresolved = 0;
  const unresolvedImportDetails: { file: string; line: number; specifier: string }[] = [];
  const countedImportKeys = new Set<string>();

  for (const [file, mod] of modules.entries()) {
    for (const binding of [...mod.imports.values(), ...mod.starImports]) {
      const dedupKey = `${file}:${binding.line}:${binding.rawModule}:${binding.importedName || ''}`;
      if (countedImportKeys.has(dedupKey)) continue;
      countedImportKeys.add(dedupKey);

      if (binding.resolvedFile) {
        modulesResolved++;
        // Follow `__init__.py` re-export chain if importing a symbol from a package
        if (binding.importedName && binding.importedName !== '*') {
          const target = followReExport(modules, binding.resolvedFile, binding.importedName, 0);
          if (target) {
            binding.resolvedFile = target.file;
            binding.resolvedSymbol = target.symbolName;
          }
        }
      } else if (binding.isLocalCandidate && !binding.isExternal) {
        // Only count as unresolved if it looks like a local import (relative or shares top-level dir with repo)
        if (binding.isRelative || looksLikeLocalModule(binding.rawModule, modules)) {
          modulesUnresolved++;
          unresolvedImportDetails.push({
            file,
            line: binding.line,
            specifier: binding.importedName
              ? `from ${binding.rawModule} import ${binding.importedName}`
              : `import ${binding.rawModule}`,
          });
        }
      }
    }
  }

  // Pass 4: Framework, database, auth & route discovery
  const frameworksMap = new Map<string, { name: string; layer: 'backend' | 'fullstack'; version?: string }>();
  const databasesMap = new Map<string, string>();
  const authSet = new Set<string>();
  const routes: PyRouteRecord[] = [];

  detectEcosystemSignals(modules, frameworksMap, databasesMap, authSet);

  // Collect router mount prefixes (`app.register_blueprint`, `app.include_router`)
  const mountPrefixes = collectRouterMountPrefixes(modules);

  // Discover Flask & FastAPI decorator routes + add_url_rule
  discoverDecoratorRoutes(modules, mountPrefixes, routes);

  // Discover Django `urlpatterns` routes (including cross-file `include()`)
  discoverDjangoUrlPatterns(modules, routes);
  discoverSpecRoutes(modules, otherFiles, routes);
  // One secret for the whole application, and nobody looked up: another service is calling.
  const secrets = appMiddleware(modules).filter((m) => /compare_digest\([^\n]*(?:secret|key|token)/i.test(m.text) && /\b40[13]\b|HTTP_40[13]/.test(m.text) && !/\buser|jwt|decode\(|session/i.test(m.text));
  for (const r of routes) if (secrets.some((m) => appCovers(modules, m.appFile, r.file))) r.serviceOnly = true;

  const detectedRoutes: DetectedRoute[] = routes.map((r) => ({
    method: r.methods.join('|'),
    path: r.path,
    file: r.file,
    line: r.line,
    hasAuthMiddleware: r.authMarkers.length > 0 || r.dependencyCallables.some((d) => isAuthDependencyName(d.name)),
  }));

  return {
    modules,
    moduleNameToFile,
    allFunctionsById,
    routes,
    detectedRoutes,
    detectedFrameworks: Array.from(frameworksMap.values()),
    detectedDatabases: Array.from(databasesMap.entries()).map(([name, evidence]) => ({ name, evidence })),
    detectedAuthMechanisms: Array.from(authSet),
    modulesResolved,
    modulesUnresolved,
    unresolvedImportDetails,
    dynamicImportsUnresolved,
    functionsIndexed,
    indexingMs: Date.now() - start,
  };
}

// ── Symbol & Re-export Resolution Utilities (Exported for Taint & Auth) ─────

function inspectRouterOrInstanceAssign(
  mod: PyModuleInfo,
  varName: string,
  value: PyAstNode,
  line: number,
): void {
  if (value._type !== 'Call') return;
  const call = value as PyCall;
  const dotted = getDottedName(call.func) || '';
  const short = dotted.split('.').pop() || '';
  if (short === 'Flask' || short === 'Blueprint' || short === 'FastAPI' || short === 'APIRouter') {
    const prefixNode = getKeywordArg(call, 'url_prefix') || getKeywordArg(call, 'prefix');
    const prefix = extractConstString(prefixNode) || '';
    const depsNode = getKeywordArg(call, 'dependencies');
    const deps = extractDependsNamesFromNode(depsNode).map((d) => d.name);
    mod.routerInstances.set(varName, {
      kind: short,
      prefix,
      dependencies: deps,
      line,
    });
  } else if (/^[A-Z][A-Za-z0-9_]*$/.test(short)) {
    mod.instanceTypes.set(varName, short);
  }
}

function followReExport(
  modules: Map<string, PyModuleInfo>,
  file: string,
  symbolName: string,
  depth: number,
): { file: string; symbolName: string } | null {
  if (depth > 4) return null;
  const mod = modules.get(file);
  if (!mod) return null;
  if (mod.functions.has(symbolName) || mod.classes.has(symbolName) || mod.topLevelAssigns.has(symbolName)) {
    return { file, symbolName };
  }
  const imp = mod.imports.get(symbolName);
  if (imp && imp.resolvedFile) {
    const nextName = imp.importedName || symbolName;
    if (imp.resolvedFile !== file) {
      return followReExport(modules, imp.resolvedFile, nextName, depth + 1);
    }
  }
  for (const star of mod.starImports) {
    if (star.resolvedFile && star.resolvedFile !== file) {
      const found = followReExport(modules, star.resolvedFile, symbolName, depth + 1);
      if (found) return found;
    }
  }
  return null;
}

function looksLikeLocalModule(rawMod: string, modules: Map<string, PyModuleInfo>): boolean {
  if (!rawMod) return false;
  const top = rawMod.split('.')[0];
  if (KNOWN_EXTERNAL_PACKAGES.has(top)) return false;
  for (const m of modules.values()) {
    if (m.moduleNames.some((mn) => mn === top || mn.startsWith(`${top}.`))) {
      return true;
    }
  }
  return false;
}

export function resolvePythonCallable(
  graph: PythonProjectGraph,
  fromFile: string,
  dottedName: string,
  enclosingClass?: string,
): { fn?: PyFunctionSymbol; cls?: PyClassSymbol } {
  const mod = graph.modules.get(fromFile);
  if (!mod || !dottedName) return {};

  const parts = dottedName.split('.');

  // 1. self.method or cls.method inside a class
  if ((parts[0] === 'self' || parts[0] === 'cls') && parts.length === 2 && enclosingClass) {
    const cls = mod.classes.get(enclosingClass);
    if (cls) {
      const m = cls.methods.get(parts[1]);
      if (m) return { fn: m, cls };
    }
  }

  // 2. Simple local function or class name
  if (parts.length === 1) {
    const localFn = mod.functions.get(parts[0]);
    if (localFn) return { fn: localFn };
    const localCls = mod.classes.get(parts[0]);
    if (localCls) return { cls: localCls };

    // Nested function in same file
    const nested = mod.allFunctions.find((f) => f.name === parts[0]);
    if (nested) return { fn: nested };

    // Imported symbol (`from x import foo as bar`)
    const imp = mod.imports.get(parts[0]);
    if (imp && imp.resolvedFile) {
      const targetMod = graph.modules.get(imp.resolvedFile);
      const symName = imp.resolvedSymbol || imp.importedName || parts[0];
      if (targetMod) {
        const fn = targetMod.functions.get(symName);
        if (fn) return { fn };
        const cls = targetMod.classes.get(symName);
        if (cls) return { cls };
      }
    }

    // Star imports
    for (const star of mod.starImports) {
      if (!star.resolvedFile) continue;
      const targetMod = graph.modules.get(star.resolvedFile);
      if (!targetMod) continue;
      const fn = targetMod.functions.get(parts[0]);
      if (fn) return { fn };
      const cls = targetMod.classes.get(parts[0]);
      if (cls) return { cls };
    }
    return {};
  }

  // 3. Two+ part call: `module_alias.func`, `ClassName.method`, or `instance.method`
  const head = parts[0];
  const tail = parts[parts.length - 1];

  // Local class static/class method
  const localCls = mod.classes.get(head);
  if (localCls && parts.length === 2) {
    const m = localCls.methods.get(tail);
    if (m) return { fn: m, cls: localCls };
  }

  // Local module-scope instance `svc.fetch_invoice(...)`
  const instClsName = mod.instanceTypes.get(head);
  if (instClsName && parts.length === 2) {
    const resolvedCls = resolvePythonCallable(graph, fromFile, instClsName).cls;
    if (resolvedCls) {
      const m = resolvedCls.methods.get(tail);
      if (m) return { fn: m, cls: resolvedCls };
    }
  }

  // Imported module or imported class: `services.run_cmd` or `InvoiceService.get_by_id`
  const imp = mod.imports.get(head) || mod.imports.get(parts.slice(0, -1).join('.'));
  if (imp && imp.resolvedFile) {
    const targetMod = graph.modules.get(imp.resolvedFile);
    if (targetMod) {
      // Case A: `from services import InvoiceService` -> `InvoiceService.get()`
      const importedSym = imp.resolvedSymbol || imp.importedName;
      if (importedSym && targetMod.classes.has(importedSym)) {
        const cls = targetMod.classes.get(importedSym)!;
        const m = cls.methods.get(tail);
        if (m) return { fn: m, cls };
      }
      // Case B: `import services.runner as runner` -> `runner.execute()`
      const directFn = targetMod.functions.get(tail);
      if (directFn) return { fn: directFn };
      const directCls = targetMod.classes.get(tail);
      if (directCls) return { cls: directCls };

      // Case C: `import services` -> `services.runner.execute()`
      if (parts.length >= 3) {
        const subModPath = graph.moduleNameToFile.get(parts.slice(0, -1).join('.'));
        if (subModPath) {
          const subMod = graph.modules.get(subModPath);
          const fn = subMod?.functions.get(tail);
          if (fn) return { fn };
          const cls = subMod?.classes.get(tail);
          if (cls) return { cls };
        }
      }

      // Case D: `runner.service_instance.method()`
      if (parts.length === 2) {
        const targetInstCls = targetMod.instanceTypes.get(parts[1]);
        if (targetInstCls) {
          const cls = targetMod.classes.get(targetInstCls);
          if (cls) return { cls };
        }
      }
    }
  }

  // Fallback: resolve `a.b.c` directly via moduleNameToFile
  const modKey = parts.slice(0, -1).join('.');
  const directFile = graph.moduleNameToFile.get(modKey);
  if (directFile) {
    const targetMod = graph.modules.get(directFile);
    const fn = targetMod?.functions.get(tail);
    if (fn) return { fn };
    const cls = targetMod?.classes.get(tail);
    if (cls) return { cls };
  }

  return {};
}

// ── Ecosystem Signal & Route Extractors ─────────────────────────────────────

function detectEcosystemSignals(
  modules: Map<string, PyModuleInfo>,
  frameworks: Map<string, { name: string; layer: 'backend' | 'fullstack'; version?: string }>,
  databases: Map<string, string>,
  authSet: Set<string>,
): void {
  for (const [file, mod] of modules.entries()) {
    for (const imp of mod.imports.values()) {
      const m = imp.rawModule;
      const top = m.split('.')[0];
      if (top === 'flask' || top.startsWith('flask_')) {
        frameworks.set('Flask', { name: 'Flask', layer: 'backend' });
      }
      if (top === 'django' || top === 'rest_framework') {
        frameworks.set('Django', { name: 'Django', layer: 'fullstack' });
        if (top === 'rest_framework') {
          frameworks.set('Django REST Framework', { name: 'Django REST Framework', layer: 'backend' });
        }
      }
      if (top === 'fastapi') {
        frameworks.set('FastAPI', { name: 'FastAPI', layer: 'backend' });
      }
      if (top === 'starlette' && !frameworks.has('FastAPI')) {
        frameworks.set('Starlette', { name: 'Starlette', layer: 'backend' });
      }

      // Databases / ORMs
      if (top === 'sqlalchemy' || top === 'flask_sqlalchemy' || top === 'sqlmodel') {
        databases.set('SQLAlchemy', `Imported ${m} in ${file}`);
      } else if (m.startsWith('django.db')) {
        databases.set('Django ORM', `Imported ${m} in ${file}`);
      } else if (top === 'sqlite3') {
        databases.set('SQLite (sqlite3)', `Imported sqlite3 in ${file}`);
      } else if (top === 'psycopg2' || top === 'psycopg' || top === 'asyncpg') {
        databases.set('PostgreSQL', `Imported ${top} in ${file}`);
      } else if (top === 'pymysql' || top === 'mysql' || top === 'MySQLdb') {
        databases.set('MySQL', `Imported ${top} in ${file}`);
      } else if (top === 'pymongo' || top === 'motor' || top === 'mongoengine' || top === 'beanie') {
        databases.set('MongoDB (PyMongo/Motor)', `Imported ${top} in ${file}`);
      } else if (top === 'redis') {
        databases.set('Redis', `Imported redis in ${file}`);
      }

      // Auth mechanisms
      if (top === 'flask_login') authSet.add('Flask-Login (session auth)');
      if (top === 'flask_jwt_extended') authSet.add('Flask-JWT-Extended');
      if (m.startsWith('django.contrib.auth')) authSet.add('Django Auth');
      if (m.startsWith('rest_framework.permissions') || m.startsWith('rest_framework.authentication')) {
        authSet.add('DRF Permissions/Auth');
      }
      if (m.startsWith('fastapi.security')) authSet.add('FastAPI Security / OAuth2');
      if (top === 'jwt' || top === 'jose') authSet.add('JWT (PyJWT / python-jose)');
      if (top === 'passlib' || top === 'bcrypt' || top === 'argon2') authSet.add('Password Hashing');
    }
  }
}

interface RouterMountInfo {
  prefix: string;
  dependencies: string[];
}

function collectRouterMountPrefixes(modules: Map<string, PyModuleInfo>): Map<string, RouterMountInfo> {
  // Keyed by `${targetFile}::${routerVarName}`
  const mounts = new Map<string, RouterMountInfo>();

  for (const [file, mod] of modules.entries()) {
    if (!mod.parsed.ok || !mod.parsed.ast) continue;
    walkPyAst(mod.parsed.ast, (node) => {
      if (node._type !== 'Call') return;
      const call = node as PyCall;
      const dotted = getDottedName(call.func) || '';
      const method = dotted.split('.').pop() || '';
      if (method !== 'register_blueprint' && method !== 'include_router') return;
      const arg0 = call.args[0];
      const routerRef = getDottedName(arg0);
      if (!routerRef) return;

      const prefixNode = getKeywordArg(call, 'url_prefix') || getKeywordArg(call, 'prefix');
      const prefix = extractConstString(prefixNode) || '';
      const deps = collectDependencies(modules, file, getKeywordArg(call, 'dependencies')).map((d) => d.name);

      // Resolve where the blueprint/router variable lives
      const parts = routerRef.split('.');
      let targetFile = file;
      let targetVar = routerRef;
      if (parts.length === 1) {
        const imp = mod.imports.get(parts[0]);
        if (imp?.resolvedFile) {
          targetFile = imp.resolvedFile;
          targetVar = imp.resolvedSymbol || imp.importedName || parts[0];
        }
      } else {
        const imp = mod.imports.get(parts[0]);
        if (imp?.resolvedFile) {
          targetFile = imp.resolvedFile;
          targetVar = parts[parts.length - 1];
        }
      }

      mounts.set(`${targetFile}::${targetVar}`, { prefix, dependencies: deps });
    });
  }

  return mounts;
}

function isAuthDependencyName(name: string): boolean {
  const lower = name.toLowerCase();
  return /(?:current_user|get_user|auth|verify_token|verify_jwt|require_user|require_auth|require_role|require_admin|require_permission|security|oauth2|bearer|api_key|session_user|authenticated)/.test(
    lower,
  );
}

interface SpecOperation { path: string; method: string; operationId: string; secured: boolean }

/** OpenAPI / Swagger operations. YAML is read by indentation: only path, method, operationId and security matter. */
function specOperations(content: string): SpecOperation[] {
  if (content.trimStart().startsWith('{')) {
    try {
      const doc = JSON.parse(content) as { security?: unknown[]; paths?: Record<string, Record<string, { operationId?: string; security?: unknown[] }>> };
      return Object.entries(doc.paths || {}).flatMap(([path, methods]) =>
        Object.entries(methods || {}).flatMap(([method, op]) =>
          typeof op?.operationId === 'string'
            ? [{ path, method, operationId: op.operationId, secured: (op.security ?? doc.security ?? []).length > 0 }]
            : [],
        ),
      );
    } catch {
      return [];
    }
  }
  const out: SpecOperation[] = [];
  let path = '';
  let current: SpecOperation | null = null;
  const flush = () => {
    if (current?.operationId) out.push(current);
    current = null;
  };
  const globallySecured = /^security:/m.test(content);
  for (const line of content.split(/\r?\n/)) {
    const pathKey = /^\s{1,4}["']?(\/[^"':\s]*)["']?:\s*$/.exec(line);
    const method = /^\s+(get|post|put|patch|delete):\s*$/.exec(line);
    if (pathKey) {
      flush();
      path = pathKey[1];
    } else if (method && path) {
      flush();
      current = { path, method: method[1], operationId: '', secured: globallySecured };
    } else if (current) {
      const id = /^\s+operationId:\s*["']?([\w.]+)/.exec(line);
      if (id) current.operationId = id[1];
      else if (/^\s+security:/.test(line)) current.secured = !/\[\s*\]\s*$/.test(line);
    }
  }
  flush();
  return out;
}

/** connexion-style routing: the handler is named in the API description, not by a decorator. */
function discoverSpecRoutes(
  modules: Map<string, PyModuleInfo>,
  files: { path: string; content: string }[],
  routes: PyRouteRecord[],
): void {
  for (const file of files) {
    if (!/\.(?:ya?ml|json)$/i.test(file.path) || !file.content.includes('operationId') || !/^\s*\{?\s*["']?(?:openapi|swagger)["']?\s*:/m.test(file.content)) continue;
    const dirs = normalizePath(file.path).split('/').slice(0, -1);
    for (const op of specOperations(file.content)) {
      const parts = op.operationId.split('.');
      const name = parts.pop()!;
      let handler: PyFunctionSymbol | undefined;
      for (let i = dirs.length; i >= 0 && !handler && parts.length; i--) {
        const base = [...dirs.slice(0, i), ...parts].join('/');
        handler = (modules.get(`${base}.py`) || modules.get(`${base}/__init__.py`))?.functions.get(name);
      }
      if (!handler || routes.some((r) => r.handlerFunction === handler)) continue;
      routes.push({
        framework: 'Flask',
        methods: [op.method.toUpperCase()],
        path: op.path,
        pathParams: extractPathParams(op.path),
        file: handler.file,
        line: handler.line,
        handlerName: handler.name,
        handlerFile: handler.file,
        handlerFunction: handler,
        decorators: handler.decorators,
        dependencyCallables: [],
        authMarkers: op.secured ? ['openapi-security'] : [],
        hasUnresolvedAuthHelper: false,
        unresolvedAuthHelperNames: [],
        allParamsAreInput: true,
      });
    }
  }
}

function discoverDecoratorRoutes(
  modules: Map<string, PyModuleInfo>,
  mountPrefixes: Map<string, RouterMountInfo>,
  routes: PyRouteRecord[],
): void {
  const HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'options', 'head', 'api_route', 'route']);

  for (const [file, mod] of modules.entries()) {
    const fileHasFlask = Array.from(mod.imports.values()).some((i) => i.rawModule.startsWith('flask'));
    const fileHasFastApi = Array.from(mod.imports.values()).some(
      (i) => i.rawModule.startsWith('fastapi') || i.rawModule.startsWith('starlette'),
    );

    for (const fn of mod.allFunctions) {
      let routeDecorator: PyDecoratorInfo | undefined;
      let routerVarName = '';
      let decMethod = '';

      for (const dec of fn.decorators) {
        const parts = dec.dottedName.split('.');
        if (parts.length >= 2) {
          const m = parts[parts.length - 1].toLowerCase();
          // `@mock.patch('boats.Client.get')` replaces an object in a test; the path of a route starts with a slash.
          if (HTTP_METHODS.has(m) && dec.callNode && /^(?:\/|$)/.test(extractConstString(dec.callNode.args[0]) ?? '')) {
            routeDecorator = dec;
            routerVarName = parts.slice(0, -1).join('.');
            decMethod = m;
            break;
          }
        }
      }

      if (!routeDecorator || !routeDecorator.callNode) continue;

      const call = routeDecorator.callNode;
      const rawPath = extractConstString(call.args[0]) || extractConstString(getKeywordArg(call, 'path')) || '/';
      const routerMeta = mod.routerInstances.get(routerVarName);
      const mountMeta = mountPrefixes.get(`${file}::${routerVarName}`);

      let framework: PythonFrameworkKind = 'Flask';
      if (routerMeta?.kind === 'FastAPI' || routerMeta?.kind === 'APIRouter') {
        framework = 'FastAPI';
      } else if (routerMeta?.kind === 'Flask' || routerMeta?.kind === 'Blueprint') {
        framework = 'Flask';
      } else if (fileHasFastApi && !fileHasFlask) {
        framework = 'FastAPI';
      } else if (decMethod === 'api_route') {
        framework = 'FastAPI';
      } else if (decMethod !== 'route' && fileHasFastApi) {
        framework = 'FastAPI';
      }

      // Extract HTTP methods
      let methods: string[] = [];
      if (decMethod === 'route' || decMethod === 'api_route') {
        const methodsNode = getKeywordArg(call, 'methods');
        if (methodsNode && (methodsNode._type === 'List' || methodsNode._type === 'Tuple' || methodsNode._type === 'Set')) {
          methods = ((methodsNode as PyListOrTuple).elts || [])
            .map((e) => extractConstString(e))
            .filter((s): s is string => Boolean(s))
            .map((s) => s.toUpperCase());
        }
        if (methods.length === 0) methods = ['GET'];
      } else {
        methods = [decMethod.toUpperCase()];
      }

      const combinedPrefix = joinUrlPath(mountMeta?.prefix, routerMeta?.prefix || '');
      const fullPath = combinedPrefix !== '/' ? joinUrlPath(combinedPrefix, rawPath) : rawPath;

      // Extract auth decorators & FastAPI Depends()/Security() callables
      const authMarkers: string[] = [];
      const unresolvedAuthHelperNames: string[] = [];
      const depCallables: PyRouteRecord['dependencyCallables'] = [];
      const injected = new Set<string>();
      const callers = new Set<string>();
      const inject = (param: string, node: PyAstNode | null | undefined) => {
        for (const d of collectDependencies(modules, file, node)) {
          depCallables.push(d);
          injected.add(param);
          if (CALLER_DEPENDENCY.test(d.name) && !TOOL_DEPENDENCY.test(d.name)) callers.add(param);
        }
      };

      // Router-level & mount-level dependencies (FastAPI)
      const routerCall = mod.topLevelAssigns.get(routerVarName)?.value;
      if (routerCall?._type === 'Call') depCallables.push(...collectDependencies(modules, file, getKeywordArg(routerCall as PyCall, 'dependencies')));
      for (const depName of mountMeta?.dependencies || []) {
        depCallables.push({ name: depName, line: routerMeta?.line || fn.line, file });
      }

      // Route decorator `dependencies=[Depends(...)]`
      depCallables.push(...collectDependencies(modules, file, getKeywordArg(call, 'dependencies')));

      // Parameter default `user=Depends(get_current_user)` and `Annotated[..., Depends(...)]`
      for (const [param, defNode] of Object.entries(fn.paramDefaults)) inject(param, defNode);
      for (const arg of [...(fn.node.args.posonlyargs || []), ...(fn.node.args.args || []), ...(fn.node.args.kwonlyargs || [])]) inject(arg.arg, arg.annotation);

      // Inspect decorators for auth checks
      for (const dec of fn.decorators) {
        if (dec === routeDecorator) continue;
        const short = dec.rawName;
        if (KNOWN_AUTH_DECORATORS.has(short) || /(?:auth|login|perm|role|admin|owner|token|jwt|guard)/i.test(short)) {
          authMarkers.push(dec.dottedName);
        } else if (!NON_AUTH_DECORATORS.has(short) && !NON_AUTH_DECORATORS.has(dec.dottedName)) {
          // Unknown custom decorator that might enforce auth — record if unresolvable
          if (/(?:check|verify|ensure|protect|restrict|access|policy|tenant)/i.test(short)) {
            unresolvedAuthHelperNames.push(dec.dottedName);
          }
        }
      }

      routes.push({
        framework,
        methods,
        path: fullPath,
        pathParams: extractPathParams(fullPath),
        file,
        line: fn.line,
        handlerName: fn.qualifiedName,
        handlerFile: file,
        handlerFunction: fn,
        decorators: fn.decorators,
        dependencyCallables: depCallables,
        authMarkers,
        injectedParams: [...injected],
        callerParams: [...callers],
        prefix: combinedPrefix !== '/' ? combinedPrefix : undefined,
        hasUnresolvedAuthHelper: unresolvedAuthHelperNames.length > 0,
        unresolvedAuthHelperNames,
      });
    }

    // Also support Flask `app.add_url_rule('/path', view_func=handler, methods=[...])`
    if (mod.parsed.ok && mod.parsed.ast) {
      walkPyAst(mod.parsed.ast, (node) => {
        if (node._type !== 'Call') return;
        const call = node as PyCall;
        const dotted = getDottedName(call.func) || '';
        if (!dotted.endsWith('.add_url_rule')) return;
        const rawPath = extractConstString(call.args[0]) || '/';
        const vfNode = getKeywordArg(call, 'view_func') || call.args[2];
        const vfName = getDottedName(vfNode);
        if (!vfName) return;
        const methodsNode = getKeywordArg(call, 'methods');
        let methods = ['GET'];
        if (methodsNode && (methodsNode._type === 'List' || methodsNode._type === 'Tuple')) {
          const parsed = ((methodsNode as PyListOrTuple).elts || [])
            .map((e) => extractConstString(e))
            .filter((s): s is string => Boolean(s))
            .map((s) => s.toUpperCase());
          if (parsed.length > 0) methods = parsed;
        }
        const localFn = mod.functions.get(vfName);
        routes.push({
          framework: 'Flask',
          methods,
          path: rawPath,
          pathParams: extractPathParams(rawPath),
          file,
          line: call.lineno || 1,
          handlerName: vfName,
          handlerFile: localFn?.file || file,
          handlerFunction: localFn,
          decorators: localFn?.decorators || [],
          dependencyCallables: [],
          authMarkers: [],
          hasUnresolvedAuthHelper: false,
          unresolvedAuthHelperNames: [],
        });
      });
    }
  }
}

function discoverDjangoUrlPatterns(modules: Map<string, PyModuleInfo>, routes: PyRouteRecord[]): void {
  const graphShim: PythonProjectGraph = {
    modules,
    moduleNameToFile: new Map(),
    allFunctionsById: new Map(),
    routes: [],
    detectedRoutes: [],
    detectedFrameworks: [],
    detectedDatabases: [],
    detectedAuthMechanisms: [],
    modulesResolved: 0,
    modulesUnresolved: 0,
    unresolvedImportDetails: [],
    dynamicImportsUnresolved: 0,
    functionsIndexed: 0,
    indexingMs: 0,
  };
  for (const [f, m] of modules.entries()) {
    for (const mn of m.moduleNames) {
      if (!graphShim.moduleNameToFile.has(mn)) graphShim.moduleNameToFile.set(mn, f);
    }
  }

  const visitedUrlFiles = new Set<string>();

  const processUrlPatterns = (file: string, prefix: string, depth: number) => {
    if (depth > 5) return;
    const visitKey = `${file}::${prefix}`;
    if (visitedUrlFiles.has(visitKey)) return;
    visitedUrlFiles.add(visitKey);

    const mod = modules.get(file);
    if (!mod) return;
    const urlAssign = mod.topLevelAssigns.get('urlpatterns');
    if (!urlAssign) return;

    // `urlpatterns += [...]` adds routes to the first list.
    const added = ((mod.parsed.ast as { body?: PyAstNode[] } | undefined)?.body ?? []).filter((n) => n._type === 'AugAssign' && getDottedName((n as unknown as { target: PyAstNode }).target) === 'urlpatterns');

    const extractCalls = (node: PyAstNode) => {
      if (node._type === 'List' || node._type === 'Tuple') {
        for (const el of (node as PyListOrTuple).elts || []) {
          extractCalls(el);
        }
      } else if (node._type === 'BinOp' && (node as { op?: string }).op === 'Add') {
        extractCalls((node as { left: PyAstNode }).left);
        extractCalls((node as { right: PyAstNode }).right);
      } else if (node._type === 'Call') {
        const call = node as PyCall;
        const fnName = (getDottedName(call.func) || '').split('.').pop() || '';
        if (fnName !== 'path' && fnName !== 're_path' && fnName !== 'url') return;
        const seg = extractConstString(call.args[0]) ?? '';
        const targetNode = call.args[1];
        if (!targetNode) return;
        const fullPath = joinUrlPath(prefix, seg.replace(/^\^/, '').replace(/\$$/, ''));

        // Handle `include('app.urls')`
        if (targetNode._type === 'Call') {
          const innerCall = targetNode as PyCall;
          const innerName = (getDottedName(innerCall.func) || '').split('.').pop() || '';
          if (innerName === 'include') {
            const incStr = extractConstString(innerCall.args[0]);
            if (incStr) {
              const incFile = graphShim.moduleNameToFile.get(incStr);
              if (incFile) {
                processUrlPatterns(incFile, fullPath, depth + 1);
              }
            }
            return;
          }
          // Handle Django Class-Based Views: `InvoiceDetailView.as_view()`
          const innerDotted = getDottedName(innerCall.func) || '';
          if (innerDotted.endsWith('.as_view')) {
            const clsRef = innerDotted.slice(0, -'.as_view'.length);
            const resolved = resolvePythonCallable(graphShim, file, clsRef);
            if (resolved.cls) {
              const cls = resolved.cls;
              const authMarkers: string[] = [];
              for (const b of cls.bases) {
                const shortBase = b.split('.').pop() || b;
                if (KNOWN_AUTH_MIXINS.has(shortBase) || /(?:Auth|Login|Perm)/i.test(shortBase)) {
                  authMarkers.push(shortBase);
                }
              }
              const permAttr = cls.classAttributes.get('permission_classes');
              if (permAttr && (permAttr._type === 'List' || permAttr._type === 'Tuple')) {
                for (const el of (permAttr as PyListOrTuple).elts || []) {
                  const pName = getDottedName(el);
                  if (pName) authMarkers.push(pName);
                }
              }

              const httpMethodNames = ['get', 'post', 'put', 'patch', 'delete', 'retrieve', 'update', 'partial_update', 'destroy'];
              let addedAny = false;
              for (const hm of httpMethodNames) {
                const m = cls.methods.get(hm);
                if (m) {
                  addedAny = true;
                  routes.push({
                    framework: 'Django',
                    methods: [hm.toUpperCase()],
                    path: fullPath,
                    pathParams: extractPathParams(fullPath),
                    file: cls.file,
                    line: m.line,
                    handlerName: m.qualifiedName,
                    handlerFile: cls.file,
                    handlerFunction: m,
                    handlerClass: cls,
                    decorators: [...cls.decorators, ...m.decorators],
                    dependencyCallables: [],
                    authMarkers,
                    hasUnresolvedAuthHelper: false,
                    unresolvedAuthHelperNames: [],
                  });
                }
              }
              if (!addedAny) {
                routes.push({
                  framework: 'Django',
                  methods: ['GET'],
                  path: fullPath,
                  pathParams: extractPathParams(fullPath),
                  file: cls.file,
                  line: cls.line,
                  handlerName: cls.name,
                  handlerFile: cls.file,
                  handlerClass: cls,
                  decorators: cls.decorators,
                  dependencyCallables: [],
                  authMarkers,
                  hasUnresolvedAuthHelper: false,
                  unresolvedAuthHelperNames: [],
                });
              }
            }
            return;
          }
        }

        // Handle Function-Based Views: `views.get_invoice` or `get_invoice`
        const viewRef = getDottedName(targetNode);
        if (!viewRef) return;
        const resolved = resolvePythonCallable(graphShim, file, viewRef);
        const fn = resolved.fn;
        const authMarkers: string[] = [];
        const unresolvedAuth: string[] = [];

        if (fn) {
          for (const dec of fn.decorators) {
            const short = dec.rawName;
            if (KNOWN_AUTH_DECORATORS.has(short) || /(?:auth|login|perm|role|admin|owner|token|jwt)/i.test(short)) {
              authMarkers.push(dec.dottedName);
            } else if (!NON_AUTH_DECORATORS.has(short) && /(?:check|verify|ensure|protect|restrict|access|policy)/i.test(short)) {
              unresolvedAuth.push(dec.dottedName);
            }
          }
        }

        routes.push({
          framework: 'Django',
          methods: ['GET', 'POST'],
          path: fullPath,
          pathParams: extractPathParams(fullPath),
          file: fn?.file || file,
          line: fn?.line || call.lineno || 1,
          handlerName: fn?.qualifiedName || viewRef,
          handlerFile: fn?.file || file,
          handlerFunction: fn,
          decorators: fn?.decorators || [],
          dependencyCallables: [],
          authMarkers,
          hasUnresolvedAuthHelper: unresolvedAuth.length > 0,
          unresolvedAuthHelperNames: unresolvedAuth,
        });
      }
    };

    extractCalls(urlAssign.value);
    for (const more of added) extractCalls((more as unknown as { value: PyAstNode }).value);
  };

  for (const [file, mod] of modules.entries()) {
    if (mod.topLevelAssigns.has('urlpatterns')) {
      processUrlPatterns(file, '', 0);
    }
  }
}

/** `@mcp.tool()`, `@server.resource("x://{id}")`, `@server.call_tool()`: the caller or its model picks the arguments. */
export function isMcpEntry(mod: PyModuleInfo, fn: PyFunctionSymbol): boolean {
  const imports = [...mod.imports.values()].some((i) => /^(?:mcp|fastmcp)(?:\.|$)/.test(i.rawModule));
  return fn.decorators.some((d) => {
    const at = d.dottedName.replace(/\(\)$/, '');
    return /\.(?:tool|resource|prompt|call_tool|read_resource|get_prompt)$/.test(at) && (imports || /mcp\w*\.\w+$/i.test(at));
  });
}

/** An MCP server is reached over the network, and not only by the program that started it. */
export function servesMcpOverNetwork(graph: PythonProjectGraph): boolean {
  return [...graph.modules.values()].some((m) => /FastMCP|\bmcp\b/.test(m.parsed.content) &&
    /transport\s*=\s*['"](?:sse|http|streamable[-_]http)['"]|\b(?:sse_app|streamable_http_app|http_app|run_sse_async|run_streamable_http_async)\(|\bSseServerTransport\(|\bStreamableHTTPSessionManager\(/.test(m.parsed.content));
}
