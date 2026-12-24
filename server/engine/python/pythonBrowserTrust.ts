/** What a Python server believes from a browser: cookies sent cross-site, sessions, tokens and cookie flags. */
import { extractConstBool, extractConstString, getDottedName, getKeywordArg, walkPyAst, type PyAstNode, type PyCall } from './pythonAstParser';
import type { PyFunctionSymbol, PyModuleInfo } from './pythonModuleGraph';
import { rule, type Emit } from './pythonStructuralAnalyzer';

const csrfRule = (title: string) => rule('PY-CSRF', 'csrf-protection-missing', title, 'Cross-Site Request Forgery (CSRF)', 'CWE-352', 'High',
  'Require a CSRF token (CSRFProtect, CsrfViewMiddleware, xsrf_cookies) and set SameSite on the session cookie.', 'Needs Review');
const jwtRule = (title: string, cwe: string, fix: string) => rule('PY-JWT-POLICY', cwe === 'CWE-613' ? 'token-without-expiry' : 'jwt-unverified', title, 'Broken Authentication', cwe, 'Medium', fix, 'Needs Review');
const cookieRule = (title: string) => rule('PY-INSECURE-CONFIG', 'py-cookie-flags', title, 'Insecure Cookie Configuration', 'CWE-1004', 'Low', 'Set HttpOnly, Secure and SameSite on session cookies.');
const fixationRule = () => rule('PY-SESSION-FIXATION', 'session-fixation', 'Session kept across login', 'Broken Authentication', 'CWE-384', 'Medium',
  'Call request.session.cycle_key() or django.contrib.auth.login() before storing the identity.', 'Needs Review');

/** Identity that a browser attaches by itself. */
const COOKIE_IDENTITY = /\bsession\s*\[|\bsession\.get\(|\bin\s+(?:g\.)?session\b|\bcurrent_user\b|\brequest\.cookies\b|\bget_secure_cookie\(/;
const COOKIE_LOGIN_DECORATOR = /(?:^|\.)(?:login_required|fresh_login_required)$/;
/** Identity the client has to add itself, which another site cannot do. */
const TOKEN_IDENTITY = /headers(?:\.get\(\s*|\[\s*)['"](?:authorization|x-[\w-]*(?:token|key|auth)[\w-]*)|HTTP_AUTHORIZATION|jwt_required|token_required|HTTPBearer|OAuth2/i;
const SIGNED_REQUEST = /\bhmac\.|compare_digest|verify_signature|construct_event|validate_signature|X-Hub-Signature/i;
const WRITE = /\.(?:commit|delete|save)\(|execute\w*\(\s*f?["'](?:\s*)(?:INSERT|UPDATE|DELETE)\b|(?:^|[\s.=(])(?:\w+_)?(?:update|delete|remove|disable|reset)_\w+\(/im;
const SECRET_LINK = /token|code|key|signature|hash/i;

/** The function's code without comments: a commented-out session check is not a session check. */
const lines = (mod: PyModuleInfo, fn: PyFunctionSymbol) => mod.parsed.content.split('\n').slice(fn.line - 1, fn.endLine).join('\n').replace(/^\s*#.*$/gm, '');

function routeMethods(fn: PyFunctionSymbol): { methods: string[]; path: string; line: number } | null {
  for (const d of fn.decorators) {
    const verb = d.dottedName.split('.').pop()!;
    const path = extractConstString(d.callNode?.args[0]) ?? '';
    if (/^(?:post|put|patch|delete|get)$/.test(verb) && path.startsWith('/')) return { methods: [verb.toUpperCase()], path, line: d.line };
    if (verb === 'route' && d.callNode) {
      const list = getKeywordArg(d.callNode, 'methods') as unknown as { elts?: PyAstNode[] } | undefined;
      return { methods: list?.elts?.map((e) => String(extractConstString(e)).toUpperCase()) ?? ['GET'], path, line: d.line };
    }
  }
  return null;
}

function flaskCsrf(mod: PyModuleInfo, emit: Emit, protectedProject: boolean, signsIn: boolean): void {
  for (const fn of mod.allFunctions) {
    const route = routeMethods(fn);
    if (!route) continue;
    const body = lines(mod, fn);
    const decorators = fn.decorators.map((d) => d.dottedName).join(' ');
    if (TOKEN_IDENTITY.test(`${decorators} ${body}`) || SIGNED_REQUEST.test(body)) continue;
    const writes = route.methods.some((m) => m !== 'GET');
    if (!writes) {
      if (!signsIn) continue;
      // Routes that carry a secret in the link are not forgeable by another site.
      const bearer = /^(?:from|import) fastapi\b/m.test(mod.parsed.content) && /\bcurrent_?user\b|get_current/i.test(body);
      // The handler's own name (`def reset_page(`) is not a call that writes.
      if (WRITE.test(body.replace(/\bdef\s+\w+/g, 'def')) && !bearer && !SECRET_LINK.test(`${route.path} ${fn.params.join(' ')}`) && !/request\.args/.test(body)) emit(csrfRule('State changed by a GET request'), route.line);
      continue;
    }
    if (/flask_httpauth|HTTPBasicAuth|HTTPTokenAuth/.test(mod.parsed.content)) continue;
    if (protectedProject || /validate_on_submit|csrf/i.test(body) || /log_?in|log_?out|sign_?(?:in|up)|register/i.test(route.path)) continue;
    // FastAPI's `current_user` dependency is normally a bearer token; only an explicit cookie counts there.
    const identity = /^(?:from|import) fastapi\b/m.test(mod.parsed.content) ? /\brequest\.(?:cookies|session)\b|\bCookie\(/ : COOKIE_IDENTITY;
    // A handler that writes or clears the session before reading it is signing someone in, not acting for them.
    const read = body.split(/\bsession\s*\[[^\]]*\]\s*=(?!=)|\bsession\.pop\(/)[0];
    const cookie = identity.test(read) || fn.decorators.some((d) => COOKIE_LOGIN_DECORATOR.test(d.dottedName));
    // A JSON body needs a CORS preflight that a plain cross-site form cannot pass.
    const jsonOnly = /request\.(?:get_)?json\b/.test(body) && !/force\s*=\s*True|request\.(?:form|files|args|values|data|POST)/.test(body);
    if (cookie && !jsonOnly) emit(csrfRule('Cookie-authenticated write without a CSRF token'), fn.line);
  }
}

function djangoCsrf(mod: PyModuleInfo, emit: Emit, signsIn: boolean): void {
  for (const fn of mod.allFunctions) {
    const exempt = fn.decorators.find((d) => /(?:^|\.)csrf_exempt$/.test(d.dottedName) || d.callNode && /(?:^|\.)csrf_exempt$/.test(getDottedName(d.callNode.args[0]) || ''));
    if (!exempt || !signsIn) continue;
    const body = lines(mod, fn);
    // A view that only reads gives another site nothing to forge. `dispatch` hands over to methods defined elsewhere.
    if (fn.name !== 'dispatch' && !WRITE.test(body) && !/request\.(?:POST|FILES|body|data|method)\b|\.(?:create|update|add|remove)\(/.test(body)) continue;
    if (!TOKEN_IDENTITY.test(body) && !SIGNED_REQUEST.test(body)) emit(csrfRule('View exempted from CSRF protection'), exempt.line);
  }
  const middleware = mod.topLevelAssigns.get('MIDDLEWARE') ?? mod.topLevelAssigns.get('MIDDLEWARE_CLASSES');
  if (!middleware) return;
  const items = (middleware.value as unknown as { elts?: PyAstNode[] }).elts?.map((e) => extractConstString(e) || '') ?? [];
  if (items.some((i) => /SessionMiddleware$/.test(i)) && !items.some((i) => /csrf/i.test(i))) emit(csrfRule('CSRF middleware is not installed'), middleware.line);
}

function tornadoCsrf(mods: PyModuleInfo[], emitIn: (mod: PyModuleInfo) => Emit): void {
  const tornado = mods.filter((m) => /\btornado\.web\b|from tornado import/.test(m.parsed.content));
  const all = tornado.map((m) => m.parsed.content).join('\n');
  if (!tornado.length || /xsrf_cookies['"]?\s*[=:]\s*True/.test(all) || !/\.render\(|get_secure_cookie|xsrf_cookies/.test(all)) return;
  for (const mod of tornado) {
    for (const fn of mod.allFunctions) {
      if (!fn.className || !/^(?:post|put|patch|delete)$/.test(fn.name)) continue;
      const body = lines(mod, fn);
      if (!TOKEN_IDENTITY.test(body) && !SIGNED_REQUEST.test(body)) emitIn(mod)(csrfRule('Tornado handler without XSRF protection'), fn.line);
    }
  }
}

/** A dict literal signed as a token, with no `exp` added anywhere in the function. */
function tokens(mod: PyModuleInfo, emit: Emit): void {
  const content = mod.parsed.content;
  const jwtImport = /^\s*(?:import jwt\b|from jose import .*\bjwt\b|import jose)/m.test(content);
  walkPyAst(mod.parsed.ast!, (n) => {
    if (n._type === 'Call') {
      const call = n as PyCall;
      const name = getDottedName(call.func) || '';
      if (/(?:^|\.)create_(?:access|refresh)_token$/.test(name) && extractConstBool(getKeywordArg(call, 'expires_delta')) === false) {
        emit(jwtRule('Token issued without an expiry', 'CWE-613', 'Remove expires_delta=False.'), call.lineno || 1);
      }
      if (jwtImport && name === 'jwt.decode' && call.args.length >= 2 && !getKeywordArg(call, 'algorithms') && !getKeywordArg(call, 'options') && !call.keywords.some((k) => !k.arg)) {
        emit(jwtRule('Token decoded without naming the allowed algorithms', 'CWE-347', "Pass algorithms=['HS256'] or the one you sign with."), call.lineno || 1);
      }
    }
  });
  if (!jwtImport) return;
  for (const fn of mod.allFunctions) {
    const body = lines(mod, fn);
    if (/['"]exp['"]|\bexp\s*=/.test(body)) continue;
    const dicts = new Map<string, PyAstNode>();
    walkPyAst(fn.node, (n) => {
      if (n._type === 'Assign') {
        const a = n as unknown as { targets: PyAstNode[]; value: PyAstNode };
        if (a.value._type === 'Dict') dicts.set(getDottedName(a.targets[0]) || '', a.value);
      }
      if (n._type !== 'Call' || getDottedName((n as PyCall).func) !== 'jwt.encode') return;
      const first = (n as PyCall).args[0];
      const payload = first?._type === 'Name' ? dicts.get(getDottedName(first)!) : first;
      const keys = (payload as unknown as { keys?: (PyAstNode | null)[] } | undefined)?.keys;
      if (payload?._type === 'Dict' && keys?.every((k) => k && extractConstString(k))) emit(jwtRule('Token signed without an exp claim', 'CWE-613', 'Add an exp claim.'), (n as PyCall).lineno || fn.line);
    });
  }
}

function cookies(mod: PyModuleInfo, emit: Emit): void {
  const topLevel = new Set([...mod.topLevelAssigns.values()].map((a) => a.line));
  walkPyAst(mod.parsed.ast!, (n) => {
    if (n._type === 'Assign') {
      const a = n as unknown as { targets: PyAstNode[]; value: PyAstNode };
      for (const t of a.targets) {
        const name = t._type === 'Subscript' ? extractConstString((t as unknown as { slice: PyAstNode }).slice) || '' : (getDottedName(t) || '').split('.').pop()!;
        // Top-level Django settings are already reported by the settings rule.
        if (/^SESSION_COOKIE_(?:HTTPONLY|SECURE)$/.test(name) && extractConstBool(a.value) === false && !(t._type === 'Name' && topLevel.has(n.lineno || 0))) emit(cookieRule(`${name} is disabled`), n.lineno || 1);
      }
    }
    if (n._type !== 'Call') return;
    const call = n as PyCall;
    if (!/(?:^|\.)(?:send_header|add_header|set_header)$/.test(getDottedName(call.func) || '') || !/^set-cookie$/i.test(extractConstString(call.args[0]) || '')) return;
    const source = mod.parsed.content.split('\n');
    let line = call.lineno || 1;
    let value = source.slice(line - 1, call.end_lineno || line).join(' ');
    // `send_header("Set-Cookie", cookie)`: the flags are wherever `cookie` was built.
    const held = call.args[1]?._type === 'Name' ? getDottedName(call.args[1]) : null;
    if (held) {
      const built = source.findIndex((l) => new RegExp(`\\b${held}\\s*=(?!=)`).test(l));
      if (built >= 0) { line = built + 1; value = source[built]; }
    }
    if (/sess|sid|token|auth|jwt/i.test(value) && !/httponly/i.test(value)) emit(cookieRule('Session cookie header without HttpOnly'), line);
  });
}

/** Django keeps the session id across login unless the view rotates it. */
function fixation(mods: PyModuleInfo[], emitIn: (mod: PyModuleInfo) => Emit): void {
  if (mods.some((m) => /cycle_key\(|session\.flush\(|from django\.contrib\.auth[\w.]* import [^\n]*\blogin\b|\bauth\.login\(|\bauth_login\(/.test(m.parsed.content))) return;
  for (const mod of mods) {
    mod.parsed.content.split('\n').forEach((line, i) => {
      if (/^\s*request\.session\[\s*['"](?:user\w*|account\w*|logged_?in|is_authenticated|authenticated)['"]\s*\]\s*=\s*(?!None|False)/.test(line)) emitIn(mod)(fixationRule(), i + 1);
    });
  }
}

export function checkBrowserTrust(mods: PyModuleInfo[], emitIn: (mod: PyModuleInfo) => Emit): void {
  const protectedProject = mods.some((m) => /\b(?:CSRFProtect|CsrfProtect|CSRFMiddleware|SeaSurf|CsrfProtector)\b|SESSION_COOKIE_SAMESITE['"\]]*\s*=\s*['"](?:Lax|Strict)|before_request[\s\S]{0,400}csrf/i.test(m.parsed.content));
  // Without any sign-in there is no identity for a forged request to borrow.
  const signsIn = mods.some((m) => /\blogin_required\b|\brequest\.(?:user|session)\b|\b(?:login|login_user|authenticate)\(/.test(m.parsed.content) || COOKIE_IDENTITY.test(m.parsed.content));
  for (const mod of mods) {
    const emit = emitIn(mod);
    flaskCsrf(mod, emit, protectedProject, signsIn);
    djangoCsrf(mod, emit, signsIn);
    tokens(mod, emit);
    cookies(mod, emit);
  }
  tornadoCsrf(mods, emitIn);
  fixation(mods, emitIn);
}
