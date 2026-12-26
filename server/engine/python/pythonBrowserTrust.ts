/** What a Python server believes from a browser: cookies sent cross-site, sessions, tokens and cookie flags. */
import { codeLines, extractConstBool, extractConstString, extractTargetIdentifiers, getDottedName, getKeywordArg, walkPyAst, type PyAstNode, type PyCall } from './pythonAstParser';
import type { PyFunctionSymbol, PyModuleInfo } from './pythonModuleGraph';
import { resolve, rule, type Emit } from './pythonStructuralAnalyzer';

const csrfRule = (title: string) => rule('PY-CSRF', 'csrf-protection-missing', title, 'Cross-Site Request Forgery (CSRF)', 'CWE-352', 'High',
  'Require a CSRF token (CSRFProtect, CsrfViewMiddleware, xsrf_cookies) and set SameSite on the session cookie.', 'Needs Review');
const jwtRule = (title: string, cwe: string, fix: string) => rule('PY-JWT-POLICY', cwe === 'CWE-613' ? 'token-without-expiry' : 'jwt-unverified', title, 'Broken Authentication', cwe, 'Medium', fix, 'Needs Review');
const cookieRule = (title: string) => rule('PY-INSECURE-CONFIG', 'py-cookie-flags', title, 'Insecure Cookie Configuration', 'CWE-1004', 'Low', 'Set HttpOnly, Secure and SameSite on session cookies.');
const tokenRule = () => rule('PY-INSECURE-RANDOM', 'weak-random', 'Token computed from values an attacker can work out', 'Weak Randomness', 'CWE-340', 'High', 'Use secrets.token_urlsafe() and store the token next to the account.', 'Needs Review');
const oldTlsRule = () => rule('PY-TLS-DISABLED', 'tls-old-version', 'Obsolete TLS or SSL version allowed', 'Insecure Transport', 'CWE-326', 'Medium', 'Leave the protocol defaults of ssl.create_default_context() alone.');
const fixationRule = (title = 'Session kept across login') => rule('PY-SESSION-FIXATION', 'session-fixation', title, 'Broken Authentication', 'CWE-384', 'Medium',
  'Call request.session.cycle_key() or django.contrib.auth.login() before storing the identity.', 'Needs Review');

/** Identity that a browser attaches by itself. */
const COOKIE_IDENTITY = /\bsession\s*\[|\bsession\.get\(|\bin\s+(?:g\.)?session\b|\bnot\s+session\b(?!\.)|\bcurrent_user\b|\brequest\.cookies\b|\bget_secure_cookie\(/;
const COOKIE_LOGIN_DECORATOR = /(?:^|\.)(?:login_required|fresh_login_required)$/;
/** Identity the client has to add itself, which another site cannot do. */
const TOKEN_IDENTITY = /headers(?:\.get\(\s*|\[\s*)['"](?:authorization|x-[\w-]*(?:token|key|auth)[\w-]*)|HTTP_AUTHORIZATION|jwt_required|token_required|HTTPBearer|OAuth2/i;
const SIGNED_REQUEST = /\bhmac\.|compare_digest|verify_signature|construct_event|validate_signature|X-Hub-Signature/i;
const WRITE = /\.(?:commit|delete|save)\(|execute\w*\(\s*f?["'](?:\s*)(?:INSERT|UPDATE|DELETE)\b|(?:^|[\s.=(])(?:\w+_)?(?:update|delete|remove|disable|reset)_\w+\(/im;
/** WRITE without the calls that also end a read. */
const CLEAR_WRITE = /\.delete\(|execute\w*\(\s*f?["'](?:\s*)(?:INSERT|UPDATE|DELETE)\b|(?:^|[\s.=(])(?:\w+_)?(?:update|delete|remove|disable|reset)_\w+\(/im;
const SECRET_LINK = /token|code|key|signature|hash/i;
const SECRET_ARG = /request\.args(?:\.get\(|\[)\s*['"]\w*(?:token|code|key|signature|hash)/i;
const SESSION_NAME = /sess|sid|token|auth|jwt/i;
/** Calls that read the request, build a page or set the caller's own cookie: nothing is changed for a forged request to abuse. */
const INERT_CALL = /^(?:render\w*|redirect|url_for|make_response|jsonify|flash|abort|get|getlist|get_json|items|keys|str|int|float|bool|len|dict|list|format|join|strip|split|lower|upper|replace|encode|decode|escape|loads|dumps|b64encode|b64decode|urlsafe_b64encode|urlsafe_b64decode|set_cookie|print|isinstance|enumerate|range|sorted)$/;
const APP = /^\w+\s*=\s*(?:\w+\.)?(?:Flask|Quart|FastAPI|Chalice|Bottle|Sanic)\(/m;

/** The function's code without comments: a commented-out session check is not a session check. */
const lines = (mod: PyModuleInfo, fn: PyFunctionSymbol) => codeLines(mod.parsed).slice(fn.line - 1, fn.endLine).join('\n').replace(/^\s*#.*$/gm, '');

const decoratorText = (mod: PyModuleInfo, fn: PyFunctionSymbol) => fn.decorators.map((d) => mod.parsed.content.split('\n').slice(d.line - 1, fn.line - 1).join('\n')).join('\n');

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

function onlyRenders(fn: PyFunctionSymbol): boolean {
  let inert = true;
  for (const statement of fn.node.body) {
    walkPyAst(statement, (n) => {
      if (n._type === 'Call' && !INERT_CALL.test((getDottedName((n as PyCall).func) || (n as unknown as { func: { attr?: string } }).func.attr || '?').split('.').pop()!)) inert = false;
      // `profile[id] = ...` keeps something; `page['title'] = ...` on a local does not, but the two look alike.
      if (n._type === 'Assign' && (n as unknown as { targets: PyAstNode[] }).targets.some((t) => t._type !== 'Name' && t._type !== 'Tuple')) inert = false;
      if ((n._type as string) === 'AugAssign' || (n._type as string) === 'Delete') inert = false;
      return inert;
    });
  }
  return inert;
}

/** The methods a `before_request` hook refuses when the browser says the request comes from another site. */
function refusedMethods(mod: PyModuleInfo, fn: PyFunctionSymbol): RegExp | null {
  const hook = fn.decorators.find((d) => /\.before_(?:app_)?request$/.test(d.dottedName) || (/\.middleware$/.test(d.dottedName) && extractConstString(d.callNode?.args[0]) === 'http'));
  const body = hook ? lines(mod, fn) : '';
  const compares = /Sec-Fetch-Site['"][^\n]*(?:==|!=|\bin\b)|['"]cross-site['"]|['"](?:Origin|Referer)['"][\s\S]*(?:!=|\bnot\s+in\b)/i;
  if (!compares.test(body) || !/\babort\(|\braise\b|\breturn\s+\S*[^\n]*\b40[013]\b/.test(body)) return null;
  // `request.method == "DELETE"` leaves every form post alone.
  const only = /\.method\s*(?:==|\bin\b)\s*([^:\n\\]*)/.exec(body)?.[1];
  return only === undefined ? /./ : new RegExp(`^(?:${only.match(/[A-Z]{3,}/g)?.join('|') ?? '-'})$`);
}

/** Hooks of the application cover every route, those of a blueprint only its own file. */
function crossSiteHooks(mods: PyModuleInfo[]): { file: string | null; methods: RegExp }[] {
  return mods.flatMap((mod) => mod.allFunctions.flatMap((fn) => {
    const methods = refusedMethods(mod, fn);
    const [owner] = fn.decorators[0]?.dottedName.split('.') ?? [];
    const whole = fn.decorators.some((d) => /before_app_request$/.test(d.dottedName)) || new RegExp(`\\b${owner}\\s*=\\s*(?:\\w+\\.)?(?:Flask|Quart|FastAPI)\\(`).test(mod.parsed.content);
    return methods ? [{ file: whole ? null : mod.file, methods }] : [];
  }));
}

/**
 * quart-auth sets its login cookie with SameSite=Lax unless told otherwise (its documentation, "Configuration"):
 * another site cannot post with it, but a link still carries it.
 */
const quartLaxLogin = (mods: PyModuleInfo[]) => mods.some((m) => /^\s*(?:from|import)\s+quart_auth\b/m.test(m.parsed.content)) &&
  !mods.some((m) => /QUART_AUTH_COOKIE_SAMESITE['"\]]*\s*[=:]\s*(?:None|['"]None)/i.test(m.parsed.content));

interface CsrfProject { protectedProject: boolean; headerAuth: Set<string>; cookieAuth: boolean; laxSession: boolean; laxLogin: boolean; hooks: { file: string | null; methods: RegExp }[] }

function flaskCsrf(mod: PyModuleInfo, emit: Emit, signsIn: boolean, { protectedProject, headerAuth, cookieAuth, laxSession, laxLogin, hooks }: CsrfProject): void {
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
      const bearer = /^(?:from|import) fastapi\b/m.test(mod.parsed.content) && (/\bcurrent_?user\b|get_current/i.test(body) || (!cookieAuth && /\b(?:principal|actor|auth|identity|claims)\s*:|Depends\(\s*(?:require_|get_auth|verify_|authenticate)/i.test(`${decoratorText(mod, fn)}\n${body}`)));
      // The provider sends the browser back here, and the state value ties that to the sign-in this browser began.
      if (/authorize_access_token\(|\.fetch_token\(/.test(body)) continue;
      // The handler's own name (`def reset_page(`) is not a call that writes.
      // Nor is a call of a function defined inside it: what that one does stands in the same text.
      const inner = [...body.matchAll(/\n\s+(?:async\s+)?def\s+(\w+)/g)].map((m) => m[1]);
      const calls = body.replace(/\bdef\s+\w+/g, 'def').replace(new RegExp(`\\b(?:${inner.join('|') || '-'})\\(`, 'g'), '(');
      if (WRITE.test(calls) && !bearer && !SECRET_LINK.test(`${route.path} ${fn.params.join(' ')}`) &&
        // A value in the query string only makes it a forgery when a signed-in visitor's data is what changes.
        (!/request\.args/.test(body) || (COOKIE_IDENTITY.test(body) && CLEAR_WRITE.test(body) && !SECRET_ARG.test(body)))) emit(csrfRule('State changed by a GET request'), route.line);
      continue;
    }
    // Flask-HTTPAuth reads the Authorization header, wherever the project creates its `auth` object.
    if (/flask_httpauth|HTTPBasicAuth|HTTPTokenAuth/.test(mod.parsed.content) || fn.decorators.some((d) => headerAuth.has(d.dottedName.split('.')[0]))) continue;
    // No page of another site can send these without the server's consent (CORS preflight).
    if (route.methods.every((m) => /^(?:PUT|PATCH|DELETE)$/.test(m))) continue;
    // Starlette's session cookie is SameSite=Lax unless told otherwise.
    if (laxSession && !/\bcookies\b|\bCookie\(/.test(body)) continue;
    // A route that takes GET as well and never asks which one it got can be reached by a link.
    const byLink = route.methods.includes('GET') && !/\.method\b/.test(body);
    if (!byLink && laxLogin && !/\bsession\b(?!\.clear\()|\bcookies\b/.test(body)) continue;
    if (!byLink && hooks.some((h) => (!h.file || h.file === mod.file) && route.methods.every((m) => /^(?:GET|HEAD|OPTIONS|PUT|PATCH|DELETE)$/.test(m) || h.methods.test(m)))) continue;
    if (protectedProject || /validate_on_submit|csrf/i.test(body) || /log_?in|log_?out|sign_?(?:in|up)|register/i.test(route.path)) continue;
    // FastAPI's `current_user` dependency is normally a bearer token; only an explicit cookie counts there.
    const identity = /^(?:from|import) fastapi\b/m.test(mod.parsed.content) ? /\brequest\.(?:cookies|session)\b|\bCookie\(/ : COOKIE_IDENTITY;
    // A handler that writes or clears the session before reading it is signing someone in, not acting for them.
    const read = body.split(/\bsession\s*\[[^\]]*\]\s*=(?!=)|\bsession\.pop\(/)[0];
    const cookie = identity.test(read) || fn.decorators.some((d) => COOKIE_LOGIN_DECORATOR.test(d.dottedName));
    // A JSON body needs a CORS preflight that a plain cross-site form cannot pass.
    const jsonOnly = /request\.(?:get_)?json\b/.test(body) && !/force\s*=\s*True|request\.(?:form|files|args|values|data|POST)/.test(body);
    if (cookie && !jsonOnly && !onlyRenders(fn)) emit(csrfRule('Cookie-authenticated write without a CSRF token'), fn.line);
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
  if (!/(?:^|\/)(?:examples?|demos?)\//.test(mod.file) && items.some((i) => /SessionMiddleware$/.test(i)) && !items.some((i) => /csrf/i.test(i))) emit(csrfRule('CSRF middleware is not installed'), middleware.line);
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
  const jwtImport = /^\s*(?:import jwt\b|from jose import .*\bjwt\b|import jose)/m.test(content) || mod.imports.get('jwt')?.rawModule === 'jwt';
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
  // `jar = SimpleCookie(); jar["session_id"] = sid`: each flag is an entry of its own.
  for (const fn of mod.allFunctions) {
    const body = lines(mod, fn);
    if (/httponly/i.test(body)) continue;
    const set = [...body.matchAll(/\b(\w+)\s*=\s*(?:\w+\.)*SimpleCookie\(\s*\)/g)].map((m) => new RegExp(`\\b${m[1]}\\[\\s*['"]\\w*(?:sess|sid|token|auth|jwt)\\w*['"]\\s*\\]\\s*=(?!=)`, 'i').exec(body)).find(Boolean);
    if (set) emit(cookieRule('Session cookie built without HttpOnly'), fn.line + body.slice(0, set.index).split('\n').length - 1);
  }
  walkPyAst(mod.parsed.ast!, (n) => {
    if (n._type === 'Assign') {
      const a = n as unknown as { targets: PyAstNode[]; value: PyAstNode };
      for (const t of a.targets) {
        const name = t._type === 'Subscript' ? extractConstString((t as unknown as { slice: PyAstNode }).slice) || '' : (getDottedName(t) || '').split('.').pop()!;
        // Top-level Django settings are already reported by the settings rule.
        if (/^(?:(?:SESSION|REMEMBER)_COOKIE_(?:HTTPONLY|SECURE)|JWT_COOKIE_SECURE)$/.test(name) && extractConstBool(a.value) === false && !(t._type === 'Name' && topLevel.has(n.lineno || 0))) emit(cookieRule(`${name} is disabled`), n.lineno || 1);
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
    codeLines(mod.parsed).forEach((line, i) => {
      if (/^\s*request\.session\[\s*['"](?:user\w*|account\w*|logged_?in|is_authenticated|authenticated)['"]\s*\]\s*=\s*(?!None|False)/.test(line)) emitIn(mod)(fixationRule(), i + 1);
    });
  }
}

/** `cookie["SESSIONID"] = params["session"]`: a link decides which session the visitor ends up in. */
function chosenSessionId(mod: PyModuleInfo, emit: Emit): void {
  const fromRequest = /\brequest\.(?:args|form|values|GET|POST|query_params|params)\b|(?:^|[\s(\[{,.])(?:params|query|qs)(?:\.get\(|\[)/;
  const source = mod.parsed.content.split('\n');
  const text = (n: PyAstNode) => source.slice((n.lineno || 1) - 1, n.end_lineno || n.lineno || 1).join('\n').replace(/^[^=]*=(?!=)/, ' ');
  for (const fn of mod.allFunctions) {
    const picked = new Set<string>();
    const isPicked = (value: PyAstNode | undefined, statement: PyAstNode) => !!value && value._type !== 'Constant' &&
      (value._type === 'Name' ? picked.has(getDottedName(value)!) : fromRequest.test(text(statement)));
    // `if "sid" in query: sid = query["sid"]` / `else: sid = new_id()`: the other branch takes nothing back.
    const otherwise = new Set<PyAstNode>();
    walkPyAst(fn.node, (n) => { if (n._type === 'If') for (const s of (n as unknown as { orelse: PyAstNode[] }).orelse) walkPyAst(s, (x) => { otherwise.add(x); }); });
    walkPyAst(fn.node, (n) => {
      if (n._type === 'Assign') {
        const a = n as unknown as { targets: PyAstNode[]; value: PyAstNode };
        for (const t of a.targets) {
          if (t._type === 'Name') { if (isPicked(a.value, n)) picked.add(getDottedName(t)!); else if (!otherwise.has(n)) picked.delete(getDottedName(t)!); }
          else if (t._type === 'Subscript' && /cookies?\d*$/i.test(getDottedName((t as unknown as { value: PyAstNode }).value) || '') &&
            /^\w*sess(?:ion)?_?id$|^sid$/i.test(extractConstString((t as unknown as { slice: PyAstNode }).slice) || '') && isPicked(a.value, n)) emit(fixationRule('Session id taken from the request'), n.lineno || 1);
        }
      }
      if (n._type === 'Call' && /\.set_cookie$/.test(getDottedName((n as PyCall).func) || '') && /^\w*sess(?:ion)?_?id$|^sid$/i.test(extractConstString((n as PyCall).args[0]) || '')) {
        const value = (n as PyCall).args[1] ?? getKeywordArg(n as PyCall, 'value');
        if (value && (value._type === 'Name' ? picked.has(getDottedName(value)!) : /^request\.(?:args|form|values|GET|POST|query_params)\b/.test(getDottedName(value) || getDottedName((value as unknown as { value?: PyAstNode }).value) || ''))) emit(fixationRule('Session id taken from the request'), n.lineno || 1);
      }
    });
  }
}

const TOKEN_NAME = /(?:^|_)(?:token|session_?id|api_?key|reset_?(?:code|key|link))$/i;
/** The clock and what a stranger knows about an account. */
const KNOWN_VALUE = /(?:^|_)(?:time|date|now|timestamp|stamp|expir\w*|e?mail|user_?name|user_?id|uid|user|id|pk)$/i;
const CLOCK_CALL = /^(?:time\.(?:time|time_ns|ctime|strftime)|(?:datetime\.)?datetime\.(?:now|utcnow|today))$/;

/** A token that is only a digest of the time, an e-mail address or a user id. */
function predictableTokens(mod: PyModuleInfo, emit: Emit): void {
  for (const fn of mod.allFunctions) {
    const env = new Map<string, PyAstNode>();
    const updates = new Map<string, PyAstNode[]>();
    const isDigest = (n: PyAstNode | undefined) => n?._type === 'Call' && /^(?:hashlib\.(?:md5|sha\w+|blake\w+)|(?:[\w.]+\.)?(?:MD5|SHA\d*)\.new)$/.test(resolve(mod, getDottedName((n as PyCall).func) || ''));
    const digestInputs = (node: PyAstNode): PyAstNode[] => {
      const inputs: PyAstNode[] = [];
      walkPyAst(node, (n) => {
        if (isDigest(n)) inputs.push(...(n as PyCall).args);
        const held = n._type === 'Name' ? getDottedName(n)! : '';
        if (held && isDigest(env.get(held))) inputs.push(...(env.get(held) as PyCall).args, ...(updates.get(held) ?? []));
      });
      return inputs;
    };
    const mixesInSecret = (node: PyAstNode): boolean => {
      let found = false;
      walkPyAst(node, (n) => { if (n._type === 'Call' && /^(?:secrets|uuid|os\.urandom|random|hmac|jwt)\b/.test(resolve(mod, getDottedName((n as PyCall).func) || ''))) found = true; });
      return found;
    };
    /** null: something in here may be secret or random. Otherwise whether it holds a guessable value at all. */
    const guessable = (node: PyAstNode, depth = 0): boolean | null => {
      if (node._type === 'Constant') return false;
      const all = (nodes: PyAstNode[]) => nodes.map((n) => guessable(n, depth + 1)).reduce<boolean | null>((a, b) => (a === null || b === null ? null : a || b), false);
      if (depth > 8) return null;
      if (node._type === 'Name' || node._type === 'Attribute') {
        const dotted = getDottedName(node) || '';
        const bound = env.get(dotted);
        if (bound) return guessable(bound, depth + 1);
        const last = dotted.split('.').pop()!;
        return KNOWN_VALUE.test(last) && !/sess|secret|salt|token|key|pass|nonce|rand/i.test(last) ? true : null;
      }
      if (node._type === 'BinOp') { const { left, right } = node as unknown as { left: PyAstNode; right: PyAstNode }; return all([left, right]); }
      if (node._type === 'JoinedStr') return all((node as unknown as { values: PyAstNode[] }).values);
      if (node._type === 'FormattedValue') return guessable((node as unknown as { value: PyAstNode }).value, depth + 1);
      if (node._type !== 'Call') return null;
      const call = node as PyCall;
      const name = resolve(mod, getDottedName(call.func) || '');
      if (CLOCK_CALL.test(name)) return true;
      if (/^(?:str|int|repr|bytes|round)$/.test(name)) return all(call.args);
      // `value.encode()`, `"{}-{}".format(a, b)`, `now.isoformat()`
      if (/(?:^|\.)(?:encode|format|strftime|isoformat|timestamp|lower|strip)$/.test(name) && call.func._type === 'Attribute') {
        const receiver = (call.func as unknown as { value: PyAstNode }).value;
        return all([receiver, ...call.args.filter((a) => a._type !== 'Constant')]);
      }
      return null;
    };
    const check = (value: PyAstNode, line: number) => {
      const inputs = digestInputs(value);
      const verdicts = inputs.map((i) => guessable(i));
      if (verdicts.length && !mixesInSecret(value) && !verdicts.includes(null) && verdicts.includes(true)) emit(tokenRule(), line);
    };
    walkPyAst(fn.node, (n) => {
      if (n._type === 'Call' && /^\w+\.update$/.test(getDottedName((n as PyCall).func) || '')) {
        const name = getDottedName((n as PyCall).func)!.split('.')[0];
        updates.set(name, [...(updates.get(name) ?? []), ...(n as PyCall).args]);
      }
      if (n._type === 'Assign') {
        const a = n as unknown as { targets: PyAstNode[]; value: PyAstNode };
        const names = a.targets.flatMap((t) => (t._type === 'Attribute' ? [getDottedName(t) || ''] : extractTargetIdentifiers(t)));
        if (names.some((name) => TOKEN_NAME.test(name.split('.').pop()!))) check(a.value, n.lineno || fn.line);
        for (const name of names) env.set(name, a.value);
      }
      const returned = n._type === 'Return' ? (n as unknown as { value?: PyAstNode }).value : undefined;
      if (returned && TOKEN_NAME.test(fn.name)) check(returned, n.lineno || fn.line);
    });
  }
}

/** Switching an obsolete protocol version back on is wrong whatever the server does. */
function oldTls(mod: PyModuleInfo, emit: Emit): void {
  walkPyAst(mod.parsed.ast!, (n) => {
    const line = n.lineno || 1;
    if (n._type === 'AugAssign') {
      const a = n as unknown as { target: PyAstNode; op: string; value: PyAstNode & { op?: string; operand?: PyAstNode } };
      if (a.op === 'BitAnd' && /\.options$/.test(getDottedName(a.target) || '') && a.value.op === 'Invert' &&
        /^ssl\.OP_NO_(?:SSLv[23]|TLSv1(?:_1)?)$/.test(resolve(mod, getDottedName(a.value.operand) || ''))) emit(oldTlsRule(), line);
    }
    if (n._type === 'Assign') {
      const a = n as unknown as { targets: PyAstNode[]; value: PyAstNode };
      if (a.targets.some((t) => /\.minimum_version$/.test(getDottedName(t) || '')) && /^ssl\.TLSVersion\.(?:SSLv3|TLSv1|TLSv1_1)$/.test(resolve(mod, getDottedName(a.value) || ''))) emit(oldTlsRule(), line);
    }
    if (n._type === 'Call' && resolve(mod, getDottedName((n as PyCall).func) || '') === 'ssl.SSLContext' &&
      /^ssl\.PROTOCOL_(?:SSLv[23]|TLSv1(?:_1)?)$/.test(resolve(mod, getDottedName((n as PyCall).args[0]) || ''))) emit(oldTlsRule(), line);
  });
}

/** Servers built on http.server have no framework to check anything: the handler that reads the session cookie is the whole check. */
function rawServerCsrf(mods: PyModuleInfo[], emitIn: (mod: PyModuleInfo) => Emit): void {
  if (!mods.some((m) => /\b(?:BaseHTTPRequestHandler|SimpleHTTPRequestHandler)\b/.test(m.parsed.content))) return;
  for (const mod of mods) {
    for (const fn of mod.allFunctions) {
      const body = lines(mod, fn);
      const cookie = /\bcookies?(?:\.get\(|\[)\s*['"]([\w-]+)['"]/i.exec(body);
      if (!cookie || !SESSION_NAME.test(cookie[1]) || /csrf|xsrf|\borigin\b|referer|same_?site/i.test(body) || TOKEN_IDENTITY.test(body)) continue;
      // Signing in or out is not acting in the visitor's name.
      if (/log_?(?:in|out)|sign_?(?:in|up)|register/i.test(`${fn.className ?? ''} ${fn.name}`)) continue;
      let write = 0;
      walkPyAst(fn.node, (n) => {
        if (write || n._type !== 'Call' || !/\.execute\w*$/.test(getDottedName((n as PyCall).func) || '')) return;
        const sql = extractConstString((n as PyCall).args[0]) || '';
        if (/^\s*(?:INSERT|UPDATE|DELETE)\b/i.test(sql) && !/\bSET\s+session\w*\s*=/i.test(sql)) write = n.lineno || fn.line;
      });
      if (write) emitIn(mod)(csrfRule('Cookie-authenticated write without a CSRF token'), write);
    }
  }
}

export function checkBrowserTrust(mods: PyModuleInfo[], emitIn: (mod: PyModuleInfo) => Emit): void {
  const protectedProject = mods.some((m) => /\b(?:CSRFProtect|CsrfProtect|CSRFMiddleware|SeaSurf|CsrfProtector)\b|SESSION_COOKIE_SAMESITE['"\]]*\s*=\s*['"](?:Lax|Strict)|before_request[\s\S]{0,400}csrf/i.test(m.parsed.content));
  // Without any sign-in there is no identity for a forged request to borrow.
  const signingIn = mods.filter((m) => /\blogin_required\b|\brequest\.(?:user|session)\b|\b(?:login|login_user|authenticate)\(/.test(m.parsed.content) || COOKIE_IDENTITY.test(m.parsed.content));
  const signsIn = signingIn.length > 0;
  const headerAuth = new Set(mods.flatMap((m) => [...m.parsed.content.matchAll(/^(\w+)\s*=\s*(?:\w+\.)?HTTP(?:Basic|Digest|Token)Auth\(/gm)].map((x) => x[1])));
  const cookieAuth = mods.some((m) => /\bSessionMiddleware\b|\bAPIKeyCookie\b|\bCookie\(|\brequest\.cookies\b/.test(m.parsed.content) && !/(?:^|\/)tests?\//.test(m.file));
  const laxSession = mods.some((m) => /(?:starlette|fastapi)\.middleware\.sessions import/.test(m.parsed.content)) && !mods.some((m) => /same_site\s*=\s*['"]none/i.test(m.parsed.content));
  const project = { protectedProject, headerAuth, cookieAuth, laxSession, laxLogin: quartLaxLogin(mods), hooks: crossSiteHooks(mods) };
  for (const mod of mods) {
    const emit = emitIn(mod);
    // A repository may hold several small apps; a sign-in in one says nothing about another.
    const folder = mod.file.slice(0, mod.file.lastIndexOf('/') + 1);
    flaskCsrf(mod, emit, APP.test(mod.parsed.content) ? signingIn.some((m) => m.file.startsWith(folder)) : signsIn, project);
    djangoCsrf(mod, emit, signsIn);
    tokens(mod, emit);
    cookies(mod, emit);
    chosenSessionId(mod, emit);
    predictableTokens(mod, emit);
    oldTls(mod, emit);
  }
  rawServerCsrf(mods, emitIn);
  tornadoCsrf(mods, emitIn);
  fixation(mods, emitIn);
}
