import type { IngestedFile, ScanMode } from '../../shared/types';
import {
  type AstNode,
  getMemberName,
  getStringValue,
  nodeLine,
  nodeText,
  parseSourceAst,
  walkAst,
} from './astParser';
import { buildCodeEvidence } from './evidenceHelper';
import { corsRefusesForeign, sessionCookieIsSameSite } from './jsBrowserTrust';
import type { RawDetection } from './layer1ConfigSecrets';
import { getRulePerspectives } from './threatMappingRegistry';

const JS_TS_EXTENSIONS = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs']);
const PROXY_CONFIG_BASENAMES = new Set([
  'nginx.conf',
  'vercel.json',
  'netlify.toml',
  '_headers',
  'caddyfile',
]);

interface ExpressAppLocation {
  file: IngestedFile;
  line: number;
  varName: string;
}

interface RouteRegistration {
  bearerOnly: boolean;
  /** `bearerOnly` for no better reason than that this file shows no cookie. */
  noCookieHere: boolean;
  file: IngestedFile;
  line: number;
  method: 'get' | 'post' | 'put' | 'patch' | 'delete';
  path: string;
  routerVar: string;
  hasRouteCsrfMiddleware: boolean;
  hasOriginCheckInHandler: boolean;
  handlerMutatesState: boolean;
  /** 'guard': a guard refuses callers without a cookie identity. 'handler': only the handler looks at it. */
  identity: 'guard' | 'handler' | null;
  mutationHint: string;
}

/** Who the caller is, taken from something the browser sends by itself. A cart or a language is not an identity, and setting the value is not reading it. */
const COOKIE_IDENTITY =
  /\breq(?:uest)?\.(?:(?:signedC|c)ookies\b(?!\??\.(?:lang|locale|theme|consent|pref|csrf|cart))|isAuthenticated\b|user\b(?!\s*=(?!=)))|\bsession\??(?:\.(?:get\(\s*['"])?|\[\s*['"])(?:is_?|current_?|access_?)?(?:user|uid|id\b|log(?:ged|_?in)|auth|account|customer|member|e?mail|token|admin|passport|role)\w*(?!\w)(?!['"\])]*\s*=(?!=))/i;
/** Guards from a package or another language feature whose body is not in the project. */
const AUTH_GUARD_NAME = /auth|log(?:ged)?_?in|restrict|protect|permission|passport|jwt|ensure|(?:require|is|check)_?(?:user|admin|session|role)/i;
const NOT_A_GUARD = /valid|limit|upload|pars|csrf/i;
const REFUSES = /\b40[13]\b|redirect|\bthrow\b|next\(\s*\w/;
/** Another site gains little by signing a visitor in or out. */
const SIGN_IN_PATH = /(?:^|[/_-])(?:log_?-?(?:in|out)[\w-]*|sign_?-?(?:in|up|out)|register|registration|auth(?:enticate)?)\/?$/i;
const SQL_WRITE = /\b(?:DELETE\s+FROM|INSERT\s+(?:IGNORE\s+)?INTO|UPDATE\s+\S+\s+SET)\b/i;
const WRITE_CALL = /^(?:(?:delete|update|insert|replace)(?:One|Many)|findOneAnd(?:Update|Delete|Remove|Replace)|findById?And(?:Update|Delete|Remove)|bulkCreate|destroy|(?:unlink|writeFile|rm)(?:Sync)?)$/;
const GENERIC_WRITE = /^(?:remove|insert|create|save|update|delete|upsert)$/;
const DATA_RECEIVER = /^(?!(?:Object|Array|Buffer|Promise|Symbol|URL|Map|Set|Reflect)\b)(?:(?:\w+\.)*(?:db|prisma|knex|collection|models?)\b|[A-Z])/;
/** A hit counter, or a link that carries its own secret, does nothing in the visitor's name. */
const COUNTER = /\$inc\b|increment|\b(?:views?|visits?|clicks?|hits)\b/i;
const SECRET_LINK = /token|code|verify|confirm|activat|unsubscribe|hash|signature|callback|webhook/i;
const SECRET_PARAM = /:\w*(?:token|code|hash|signature)/i;
/** `if (!checkCsrf(req, reply)) return;` inside the handler. */
const CSRF_CHECK = /\b(?!(?:generate|create|get|new|make|set|issue)_?(?:csrf|xsrf))\w*(?:csrf|xsrf)\w*\(\s*req/i;

/** The write in a GET handler that a link from another site can steer, or null. */
function steerableWrite(src: string, handler: AstNode, identity: boolean): string | null {
  const chosen = new Set<string>();
  const lookedUp = new Set<string>();
  const sql = new Set<string>();
  const mentions = (node: AstNode, names: Set<string>, direct: boolean): boolean => {
    let hit = false;
    walkAst(node, (n, parent) => {
      const label = parent && !parent.computed && (parent.property === n || (parent.key === n && !parent.shorthand));
      if (n.type === 'Identifier' && !label && names.has(String(n.name))) hit = true;
      if (direct && n.type === 'MemberExpression' && /^req(?:uest)?\.(?:query|params)$/.test(nodeText(src, n))) hit = true;
    });
    return hit;
  };
  const isFn = (n: AstNode) => /Function/.test(n.type);
  let found: string | null = null;
  walkAst(handler, (n) => {
    const target = (n.type === 'VariableDeclarator' ? n.id : n.type === 'AssignmentExpression' ? n.left : null) as AstNode | null;
    const value = (n.type === 'VariableDeclarator' ? n.init : n.right) as AstNode | undefined;
    if (target && value && !isFn(value) && (target.type === 'Identifier' || target.type === 'ObjectPattern')) {
      const names: string[] = [];
      walkAst(target, (t) => { if (t.type === 'Identifier') names.push(String(t.name)); });
      if (SQL_WRITE.test(nodeText(src, value))) names.forEach((name) => sql.add(name));
      // A record found with the caller's value is not the caller's value.
      if (mentions(value, chosen, true)) names.forEach((name) => (/^(?:await\s|.*\.(?:find|get|query|select|retrieve|fetch|load|by[A-Z])\w*\()/s.test(nodeText(src, value)) ? lookedUp : chosen).add(name));
    }
    if (found || n.type !== 'CallExpression') return;
    const callee = n.callee as AstNode;
    if (callee.type !== 'MemberExpression') return;
    // `db.prepare('update ...').run(email, id)`: the values may sit one call further along the chain.
    const args: AstNode[] = [];
    for (let c: AstNode | undefined = n; c?.type === 'CallExpression'; c = (c.callee as AstNode).object as AstNode | undefined) args.push(...((c.arguments as AstNode[]) || []).filter((a) => !isFn(a)));
    const name = getMemberName(callee) || '';
    const receiver = nodeText(src, callee.object as AstNode);
    const isSql = args.some((a) => (/^(?:StringLiteral|TemplateLiteral|BinaryExpression)$/.test(a.type) && SQL_WRITE.test(nodeText(src, a))) || (a.type === 'Identifier' && sql.has(String(a.name))));
    const record = identity && lookedUp.has(receiver) && /^(?:remove|deleteOne|destroy|save|delete)$/.test(name)
      // `new Friend(me, found).create()`
      || (identity && (callee.object as AstNode).type === 'NewExpression' && /^(?:create|save|insert)$/.test(name) && (mentions(callee.object as AstNode, lookedUp, false) || mentions(callee.object as AstNode, chosen, true)));
    if (!record && !isSql && !(WRITE_CALL.test(name) && !/session|socket|cache/i.test(receiver)) && !(GENERIC_WRITE.test(name) && DATA_RECEIVER.test(receiver))) return;
    const text = args.map((a) => nodeText(src, a)).join(' ');
    if (!identity && COUNTER.test(text)) return;
    // With nobody signed in, only a link that picks the record is worth reporting.
    const steered = (isSql || identity ? args : args.slice(0, 1)).some((a) => mentions(a, chosen, true) || (a.type === 'Identifier' && sql.has(String(a.name)) && mentions(a, chosen, false)));
    const ownRecord = identity && /delete|destroy|remove/i.test(isSql ? text : name) && COOKIE_IDENTITY.test(text);
    if (record || steered || ownRecord) found = `${name}(`;
  });
  return found;
}

function isJsTsFile(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  for (const ext of JS_TS_EXTENSIONS) {
    if (lower.endsWith(ext)) return true;
  }
  return false;
}

function namedFunction(n: AstNode): { id: AstNode | null; body: AstNode | undefined } {
  if (n.type === 'ObjectProperty') return { id: n.key as AstNode, body: n.value as AstNode };
  if (n.type === 'ObjectMethod') return { id: n.key as AstNode, body: n };
  const id = (n.type === 'FunctionDeclaration' || n.type === 'VariableDeclarator' ? n.id : n.type === 'AssignmentExpression' ? n.left : null) as AstNode | null;
  return { id, body: (n.type === 'VariableDeclarator' ? n.init : n.type === 'AssignmentExpression' ? n.right : n) as AstNode | undefined };
}

function isClientOnlyFile(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  return (
    lower.endsWith('.tsx') ||
    lower.endsWith('.jsx') ||
    lower.includes('/client/') ||
    lower.includes('/frontend/') ||
    lower.includes('/components/')
  );
}

function isProxyConfigFile(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  const base = lower.split('/').pop() || lower;
  return (
    PROXY_CONFIG_BASENAMES.has(base) ||
    lower.endsWith('.nginx') ||
    base.startsWith('next.config.')
  );
}

function detectWeakCspReason(cspText: string): string | null {
  const normalized = cspText.toLowerCase();
  const reasons: string[] = [];
  if (normalized.includes('unsafe-eval')) {
    reasons.push("'unsafe-eval' enables dynamic code execution via eval()/Function()");
  }
  if (
    /script-src[^;]*['"]?unsafe-inline['"]?/.test(normalized) ||
    /default-src[^;]*['"]?unsafe-inline['"]?/.test(normalized) ||
    (!normalized.includes('script-src') && !normalized.includes('style-src') && normalized.includes('unsafe-inline'))
  ) {
    reasons.push("'unsafe-inline' in script/default policy permits inline XSS execution");
  }
  if (
    /(?:default-src|script-src)[^;]*\s\*(?:\s|;|$|['"])/.test(normalized) ||
    /["']\*["']/.test(normalized)
  ) {
    reasons.push('wildcard (*) source allows loading scripts from arbitrary untrusted origins');
  }
  return reasons.length > 0 ? reasons.join('; ') : null;
}

export function runAppSecurityContextAnalysis(
  files: IngestedFile[],
  mode: ScanMode,
): { detections: RawDetection[]; filesAnalyzed: number } {
  if (mode === 'frontend') {
    return { detections: [], filesAnalyzed: 0 };
  }

  const detections: RawDetection[] = [];
  let filesAnalyzed = 0;

  // Project-wide context trackers
  const expressApps: ExpressAppLocation[] = [];
  const routes: RouteRegistration[] = [];
  /** Files whose routes stand behind a guard put before every router: `app.use((req, res, next) => ...); app.use('/admin', adminRoutes)`. */
  const behindGuard: { file: string; from: string }[] = [];

  let hasCookieSessionMiddleware = false;
  let hasCookieParserOrCookieAuth = false;
  let hasBearerAuth = false;
  let readsCookies = false;
  let hasGlobalCsrfMiddleware = false;
  let globalCsrfMinLineByFile = new Map<string, number>();
  let hasGlobalOriginRefererCheck = corsRefusesForeign(files.filter((f) => isJsTsFile(f.path)));
  let csrfTokenGeneratedAt: { file: IngestedFile; line: number } | null = null;
  let csrfImportedButUnwired = false;
  let hasSameSiteNoneCookie = false;
  // A guide that quotes `session({ cookie: ... })` sets no cookie.
  let hasSameSiteSession = sessionCookieIsSameSite(files.filter((f) => isJsTsFile(f.path) && (!/\b(?:cookieS|expressS|s)ession\s*\(/.test(f.content) || /(?:\brequire\(\s*|\bfrom\s*|\bimport\(\s*)['"][^'"\n]*session/i.test(f.content))));
  // Hand-set login cookies: null until one is seen, then whether all of them name SameSite.
  let authCookiesSameSite: boolean | null = null;

  let hasHelmetGlobal = false;
  const configuredHeadersGlobal = new Set<string>();
  const proxyConfiguredHeaders = new Set<string>();
  let hasProxyConfigFile = false;

  // 1. Inspect reverse-proxy / platform header configs (nginx.conf, vercel.json, netlify.toml, _headers)
  for (const file of files) {
    if (!isProxyConfigFile(file.path)) continue;
    hasProxyConfigFile = true;
    filesAnalyzed++;
    const lower = file.content.toLowerCase();
    const lines = file.content.split(/\r?\n/);

    if (lower.includes('content-security-policy')) {
      proxyConfiguredHeaders.add('content-security-policy');
      const cspLineIdx = lines.findIndex((l) => l.toLowerCase().includes('content-security-policy'));
      if (cspLineIdx >= 0) {
        const weakReason = detectWeakCspReason(lines[cspLineIdx]);
        if (weakReason) {
          detections.push({
            ruleId: 'BE-SEC-HEADERS-WEAK-CSP',
            vulnFamily: 'weak-csp-header',
            sinkKey: `sec-header:weak-csp:line:${cspLineIdx + 1}`,
            title: 'Weak Content-Security-Policy Configured in Proxy/Hosting Config',
            description: `Configuration file "${file.path}" defines an overly permissive Content-Security-Policy (${weakReason}).`,
            vulnerabilityCategory: 'Security Header Misconfiguration',
            cweId: 'CWE-693',
            owaspCategory: 'A05:2021 Security Misconfiguration',
            severity: 'Medium',
            confidence: 'High',
            verificationStatus: 'Confirmed',
            verificationRationale: 'Confirmed directly from explicit Content-Security-Policy header configuration.',
            engine: 'Layer 2 — Application Security Context Analyzer',
            file: file.path,
            line: cspLineIdx + 1,
            evidence: buildCodeEvidence(file, cspLineIdx + 1, 'Layer 2 — Application Security Context Analyzer'),
            perspectives: getRulePerspectives('BE-SEC-HEADERS-WEAK-CSP'),
            userFriendlyExplanation:
              'Your Content-Security-Policy header allows unsafe inline scripts, `eval()`, or wildcard external origins, weakening browser XSS protection.',
            technicalExplanation: `The configured CSP weakens script execution boundaries: ${weakReason}.`,
            attackScenario:
              'If an attacker injects an inline script or loads code from an untrusted origin, the weak CSP fails to block browser execution.',
            potentialImpact: 'Reduced defense-in-depth against Cross-Site Scripting (XSS) and data exfiltration.',
            recommendedRemediation:
              "Remove `'unsafe-inline'`, `'unsafe-eval'`, and wildcard `*` from `script-src`/`default-src`, and use nonce- or hash-based CSP directives.",
            verificationMethod: 'Inspect HTTP response headers and validate the policy with CSP Evaluator.',
            references: [
              { standard: 'CWE', id: 'CWE-693', label: 'Protection Mechanism Failure' },
              { standard: 'OWASP', id: 'A05:2021', label: 'Security Misconfiguration' },
            ],
            affectedComponents: ['HTTP Security Headers / Reverse Proxy'],
          });
        }
      }
    }
    if (lower.includes('x-content-type-options')) proxyConfiguredHeaders.add('x-content-type-options');
    if (lower.includes('x-frame-options') || lower.includes('frame-ancestors')) {
      proxyConfiguredHeaders.add('x-frame-options');
    }
    if (lower.includes('strict-transport-security')) proxyConfiguredHeaders.add('strict-transport-security');
    if (lower.includes('referrer-policy')) proxyConfiguredHeaders.add('referrer-policy');
    if (lower.includes('permissions-policy')) proxyConfiguredHeaders.add('permissions-policy');
  }

  // Names of middleware that authenticate from a token header and never from a cookie.
  const TOKEN_HEADER = /headers(?:\.authorization|\[\s*['"](?:authorization|x-[\w-]*(?:token|key|auth)[\w-]*))/i;
  const bearerGuards = new Set<string>();
  for (const file of files) {
    if (!isJsTsFile(file.path) || !/authorization|x-[\w-]*(?:token|key|auth)/i.test(file.content)) continue;
    const ast = parseSourceAst(file.content, file.path);
    if (!ast) continue;
    walkAst(ast, (n) => {
      const { id, body } = namedFunction(n);
      if (!id) return;
      const text = nodeText(file.content, body);
      if (/Function/.test(body?.type ?? '') && TOKEN_HEADER.test(text) && !/req\.(?:cookies|session)/.test(text)) {
        bearerGuards.add(String(id.type === 'Identifier' ? id.name : getMemberName(id)));
      }
    });
  }

  // `router.post('/x', update)` is judged by what `update` does, wherever it is declared.
  type NamedHandler = { text: string; node: AstNode; src: string };
  const namedHandlers = new Map<string, NamedHandler>();
  const byModule = new Map<string, NamedHandler>();
  // `auth.verify` and `helpers.verify` are different functions: prefer the file named after the object.
  const handlerNamed = (path: string): NamedHandler | undefined => {
    const [name, owner] = path.split('.').reverse();
    return (owner && byModule.get(`${owner.toLowerCase()}.${name}`)) || namedHandlers.get(name);
  };
  for (const file of files) {
    if (!isJsTsFile(file.path) || isClientOnlyFile(file.path) || !/=>|function/.test(file.content)) continue;
    const ast = parseSourceAst(file.content, file.path);
    if (!ast) continue;
    walkAst(ast, (n) => {
      const { id, body } = namedFunction(n);
      if (!id || !body || !/Function|ObjectMethod/.test(body.type)) return;
      const name = String(id.type === 'Identifier' ? id.name : getMemberName(id));
      // `module.exports = { requireLogin: (req, res, next) => ... }` gives way to a real declaration of the same name.
      const handler = { text: nodeText(file.content, body), node: body, src: file.content };
      if (!/^Object/.test(n.type) || !namedHandlers.has(name)) namedHandlers.set(name, handler);
      const module = `${file.path.split(/[\\/]/).pop()!.split('.')[0].toLowerCase()}.${name}`;
      if (!/^Object/.test(n.type) || !byModule.has(module)) byModule.set(module, handler);
    });
  }

  /** Reads the cookie identity itself or through a helper that is handed the request. */
  const readsIdentity = (text: string, depth = 2): boolean =>
    COOKIE_IDENTITY.test(text) ||
    (depth > 0 && [...text.matchAll(/\b([A-Za-z_$][\w$]*)\(\s*(?:req|request)\b/g)].some(([, name]) => {
      const helper = namedHandlers.get(name);
      return !!helper && helper.text !== text && readsIdentity(helper.text, depth - 1);
    }));
  const guardIdentity = (guard: string, onRoute: boolean): boolean => {
    if (/=>|\bfunction\b/.test(guard)) return REFUSES.test(guard) && readsIdentity(guard);
    return (guard.replace(/(['"`]).*?\1/g, '').match(/[A-Za-z_$][\w$.]*/g) ?? []).some((path) => {
      // A rate limiter refuses callers too, but not for who they are.
      if (/limit/i.test(path)) return false;
      const body = handlerNamed(path)?.text;
      if (body) return (onRoute || REFUSES.test(body)) && readsIdentity(body);
      return onRoute && AUTH_GUARD_NAME.test(path) && !NOT_A_GUARD.test(path);
    });
  };

  // 2. Inspect backend JS/TS files via AST for Express apps, CSRF context, and Security Header configs
  for (const file of files) {
    if (!isJsTsFile(file.path) || isClientOnlyFile(file.path)) continue;
    const ast = parseSourceAst(file.content, file.path);
    if (!ast) continue;
    filesAnalyzed++;

    const src = file.content;

    // Quick import/auth signal detection across file
    if (/\b(?:express-session|cookie-session|passport\.session)\b/.test(src)) {
      hasCookieSessionMiddleware = true;
    }
    if (/\bcookie-parser\b|\breq\.cookies\b|\breq\.session\b/.test(src)) {
      hasCookieParserOrCookieAuth = true;
    }
    if (
      /req\.headers(?:\.authorization|\[\s*['"]authorization['"]\s*\])/i.test(src) ||
      /Bearer\s+/i.test(src)
    ) {
      hasBearerAuth = true;
    }
    // A cookie that only renews the token signs nobody in on any other route.
    if (/\.(?:signedC|c)ookies\b(?!\??\.\w*[rR]efresh)|\bcookies\(\)|headers\.cookie\b|headers\[\s*['"]cookie|getCookie\(|cookie\.parse\(|\.session\b/.test(src)) readsCookies = true;
    // `res.setHeader('Set-Cookie', `sid=${id}; HttpOnly; SameSite=Lax`)`
    for (const [, text] of src.matchAll(/['"]Set-Cookie['"]\s*,\s*\[?\s*(`[^`]*`|'[^'\n]*'|"[^"\n]*")/gi)) {
      if (/(?:session|sid|token|auth|jwt)\w*=/i.test(text)) authCookiesSameSite = authCookiesSameSite !== false && /SameSite=(?:Lax|Strict)/i.test(text);
    }
    if (/\b(?:csurf|csrf-csrf|doubleCsrf|lusca\.csrf|tiny-csrf)\b/.test(src)) {
      csrfImportedButUnwired = true;
    }

    const routerHasCsrfInFile = new Set<string>();
    const routerGuards = new Map<string, string[]>();

    walkAst(ast, (node) => {
      // Detect `const app = express()`
      if (node.type === 'VariableDeclarator') {
        const id = node.id as AstNode | undefined;
        const init = node.init as AstNode | undefined;
        if (id?.type === 'Identifier' && init?.type === 'CallExpression') {
          const calleeText = nodeText(src, init.callee as AstNode);
          if (calleeText === 'express' || calleeText.endsWith('.express')) {
            expressApps.push({ file, line: nodeLine(node), varName: String(id.name) });
          }
        }
      }

      if (node.type !== 'CallExpression') return;
      const callee = node.callee as AstNode | undefined;
      const args = (node.arguments as AstNode[] | undefined) || [];
      const calleeText = nodeText(src, callee);
      const methodName = callee?.type === 'MemberExpression' ? getMemberName(callee) : null;

      // Detect auth cookie issuance via res.cookie(...)
      if (methodName === 'cookie' && args.length >= 2) {
        const cookieName = getStringValue(args[0]) || nodeText(src, args[0]);
        if (/(session|sid|token|auth|jwt|user|login|csrf)/i.test(cookieName)) {
          hasCookieParserOrCookieAuth = true;
        }
        if (args[2] && /sameSite\s*:\s*['"]none['"]/i.test(nodeText(src, args[2]))) {
          hasSameSiteNoneCookie = true;
        }
        if (/(session|sid|token|auth|jwt)/i.test(cookieName)) {
          authCookiesSameSite = authCookiesSameSite !== false && /sameSite\s*:\s*(?:['"](?:strict|lax)['"]|true)/i.test(nodeText(src, args[2]));
        }
      }

      // Detect req.csrfToken() / generateToken() usage
      if (methodName === 'csrfToken' || /\bgenerateCsrfToken\b|\bgenerateToken\b/.test(calleeText)) {
        if (!csrfTokenGeneratedAt) {
          csrfTokenGeneratedAt = { file, line: nodeLine(node) };
        }
      }

      // Detect `app.use(...)` / `router.use(...)` middleware registrations
      if (methodName === 'use' && callee?.type === 'MemberExpression' && args.length >= 1) {
        const targetObj = nodeText(src, callee.object as AstNode);
        const callArgsText = args.map((a) => nodeText(src, a)).join(', ');

        // Only what every request passes counts for the routers of other files.
        if (/^(?:app|server)$/.test(targetObj)) {
          if (args[0].type !== 'StringLiteral') { if (args.some((a) => guardIdentity(nodeText(src, a), false))) behindGuard.push({ file: file.path, from: '' }); }
          else if (behindGuard.some((g) => g.file === file.path && !g.from)) for (const a of args.slice(1)) {
            const from = (/\brequire\(\s*['"]([^'"]+)/.exec(nodeText(src, a)) ?? new RegExp(`\\b${nodeText(src, a).replace(/\W.*$/s, '')}\\b[^;\\n]*(?:require\\(\\s*|\\bfrom\\s*)['"]([^'"]+)`).exec(src))?.[1];
            if (from) behindGuard.push({ file: '', from: from.replace(/^(?:\.\.?\/)+|\.[cm]?[jt]s$/g, '') });
          }
        }
        routerGuards.set(targetObj, [...(routerGuards.get(targetObj) ?? []), ...args.map((a) => nodeText(src, a))]);

        // A SameSite session cookie is not sent with a cross-site POST.
        if (/\bsession\s*\(/i.test(callArgsText) && /sameSite\s*:\s*(?:['"](?:strict|lax)['"]|true)/i.test(callArgsText)) hasSameSiteSession = true;

        // Session middleware
        if (/\b(?:session|cookieSession|cookieParser)\s*\(/.test(callArgsText)) {
          if (/\bsession\s*\(|\bcookieSession\s*\(/i.test(callArgsText)) {
            hasCookieSessionMiddleware = true;
          } else {
            hasCookieParserOrCookieAuth = true;
          }
        }

        // Global / router CSRF middleware
        if (
          /\b(?:csurf|csrfProtection|csrfMiddleware|doubleCsrfProtection|verifyCsrf|csrfCheck|lusca\.csrf|csrf(?=\s*\())\b/i.test(
            callArgsText,
          )
        ) {
          hasGlobalCsrfMiddleware = true;
          routerHasCsrfInFile.add(targetObj);
          const line = nodeLine(node);
          const key = `${file.path}::${targetObj}`;
          if (line < (globalCsrfMinLineByFile.get(key) ?? Infinity)) globalCsrfMinLineByFile.set(key, line);
        }

        // Custom Origin/Referer verification middleware
        if (
          (/req\.headers\.origin|req\.headers\.referer|req\.get\s*\(\s*['"](?:origin|referer)['"]/i.test(
            callArgsText,
          ) &&
            /(403|status\s*\(\s*403|Forbidden|allowedOrigins|startsWith|includes)/i.test(callArgsText))
        ) {
          hasGlobalOriginRefererCheck = true;
        }

        // Helmet middleware & explicitly disabled Helmet directives
        // `const secure = helmet({...}); app.use((req, res, next) => secure(req, res, next))`
        if (/=\s*(?:\([^()]*\)\s*=>\s*)?helmet\(/.test(src)) hasHelmetGlobal = true;
        for (const arg of args) {
          if (arg.type === 'CallExpression') {
            const innerCallee = nodeText(src, arg.callee as AstNode);
            if (innerCallee === 'helmet' || innerCallee.startsWith('helmet.')) {
              hasHelmetGlobal = true;
              const hArgs = (arg.arguments as AstNode[] | undefined) || [];
              if (hArgs.length >= 1 && hArgs[0].type === 'ObjectExpression') {
                const props = (hArgs[0].properties as AstNode[] | undefined) || [];
                const disabledControls: string[] = [];
                for (const p of props) {
                  if (p.type !== 'ObjectProperty') continue;
                  const k = (p.key as AstNode | undefined)?.name || getStringValue(p.key as AstNode);
                  const v = p.value as AstNode | undefined;
                  if (
                    k &&
                    /^(contentSecurityPolicy|frameguard|hsts|noSniff|crossOriginOpenerPolicy)$/i.test(String(k)) &&
                    v?.type === 'BooleanLiteral' &&
                    v.value === false
                  ) {
                    disabledControls.push(String(k));
                  }
                  if (k === 'contentSecurityPolicy' && v && v.type === 'ObjectExpression') {
                    const cspObjText = nodeText(src, v);
                    const weakReason = detectWeakCspReason(cspObjText);
                    if (weakReason) {
                      detections.push({
                        ruleId: 'BE-SEC-HEADERS-WEAK-CSP',
                        vulnFamily: 'weak-csp-header',
                        sinkKey: `sec-header:weak-csp:line:${nodeLine(v)}`,
                        title: 'Weak Content-Security-Policy Directives Configured in Helmet',
                        description: `Helmet Content-Security-Policy explicitly allows unsafe script execution (${weakReason}).`,
                        vulnerabilityCategory: 'Security Header Misconfiguration',
                        cweId: 'CWE-693',
                        owaspCategory: 'A05:2021 Security Misconfiguration',
                        severity: 'Medium',
                        confidence: 'High',
                        verificationStatus: 'Confirmed',
                        verificationRationale: 'Confirmed directly from Helmet `contentSecurityPolicy` options object.',
                        engine: 'Layer 2 — Application Security Context Analyzer',
                        file: file.path,
                        line: nodeLine(v),
                        evidence: buildCodeEvidence(file, nodeLine(v), 'Layer 2 — Application Security Context Analyzer'),
                        perspectives: getRulePerspectives('BE-SEC-HEADERS-WEAK-CSP'),
                        userFriendlyExplanation:
                          'Even though Helmet is installed, its Content-Security-Policy explicitly permits unsafe inline scripts, `eval()`, or wildcard script origins.',
                        technicalExplanation: `Configured Helmet CSP weakens XSS containment: ${weakReason}.`,
                        attackScenario:
                          'An XSS payload executes inline or loads external scripts because the configured CSP explicitly permits it.',
                        potentialImpact: 'Bypasses browser-enforced XSS mitigation.',
                        recommendedRemediation:
                          "Remove `'unsafe-inline'`, `'unsafe-eval'`, and `*` from `scriptSrc`/`defaultSrc`, and enforce strict nonces or hashes.",
                        verificationMethod: 'Inspect the `Content-Security-Policy` response header and verify no unsafe directives remain.',
                        references: [
                          { standard: 'CWE', id: 'CWE-693', label: 'Protection Mechanism Failure' },
                          { standard: 'OWASP', id: 'A05:2021', label: 'Security Misconfiguration' },
                        ],
                        affectedComponents: ['Express Helmet Middleware'],
                      });
                    }
                  }
                }

                if (disabledControls.length > 0) {
                  detections.push({
                    ruleId: 'BE-SEC-HEADERS-HELMET-DISABLED',
                    vulnFamily: 'helmet-protection-disabled',
                    sinkKey: `sec-header:helmet-disabled:${disabledControls.sort().join(',')}:line:${nodeLine(arg)}`,
                    title: `Helmet Security Header Protection Explicitly Disabled (${disabledControls.join(', ')})`,
                    description: `Express Helmet middleware explicitly disables ${disabledControls.join(', ')} via boolean \`false\` configuration.`,
                    vulnerabilityCategory: 'Security Header Misconfiguration',
                    cweId: 'CWE-693',
                    owaspCategory: 'A05:2021 Security Misconfiguration',
                    severity: disabledControls.includes('contentSecurityPolicy') ? 'Medium' : 'Low',
                    confidence: 'High',
                    verificationStatus: 'Confirmed',
                    verificationRationale: `Confirmed explicit \`${disabledControls.map((c) => `${c}: false`).join(', ')}\` in Helmet middleware configuration.`,
                    engine: 'Layer 2 — Application Security Context Analyzer',
                    file: file.path,
                    line: nodeLine(arg),
                    evidence: buildCodeEvidence(file, nodeLine(arg), 'Layer 2 — Application Security Context Analyzer'),
                    perspectives: getRulePerspectives('BE-SEC-HEADERS-HELMET-DISABLED'),
                    userFriendlyExplanation:
                      `Your server uses Helmet for browser security headers, but explicitly turned off ${disabledControls.join(', ')}, leaving clickjacking, MIME-sniffing, or XSS protections weakened.`,
                    technicalExplanation:
                      `Explicitly passing \`false\` for ${disabledControls.join(', ')} removes Helmet’s default HTTP defense-in-depth headers.`,
                    attackScenario:
                      'Attackers chain clickjacking (missing frameguard) or XSS (missing CSP) against authenticated user sessions.',
                    potentialImpact: 'Weakened browser-level XSS, clickjacking, and transport enforcement.',
                    recommendedRemediation:
                      'Re-enable the disabled Helmet protections and configure explicit directives tailored to your application assets instead of disabling them globally.',
                    verificationMethod: 'Check HTTP response headers using `curl -I` and verify CSP, X-Frame-Options, and X-Content-Type-Options are present.',
                    references: [
                      { standard: 'CWE', id: 'CWE-693', label: 'Protection Mechanism Failure' },
                      { standard: 'OWASP', id: 'A05:2021', label: 'Security Misconfiguration' },
                    ],
                    affectedComponents: ['Express Helmet Middleware'],
                  });
                }
              }
            }
          }
        }
      }

      // Detect custom response headers: res.setHeader(...) / res.header(...) / res.set(...)
      if ((methodName === 'setHeader' || methodName === 'header' || methodName === 'set') && args.length >= 2) {
        const headerName = getStringValue(args[0])?.toLowerCase();
        const headerVal = getStringValue(args[1]) || nodeText(src, args[1]);
        if (headerName) {
          if (
            [
              'content-security-policy',
              'x-content-type-options',
              'x-frame-options',
              'referrer-policy',
              'strict-transport-security',
              'permissions-policy',
            ].includes(headerName)
          ) {
            configuredHeadersGlobal.add(headerName);
          }

          if (headerName === 'content-security-policy') {
            const weakReason = detectWeakCspReason(headerVal);
            if (weakReason) {
              detections.push({
                ruleId: 'BE-SEC-HEADERS-WEAK-CSP',
                vulnFamily: 'weak-csp-header',
                sinkKey: `sec-header:weak-csp:line:${nodeLine(node)}`,
                title: 'Overly Permissive Content-Security-Policy Header Configured',
                description: `Custom HTTP response sets an insecure Content-Security-Policy header (${weakReason}).`,
                vulnerabilityCategory: 'Security Header Misconfiguration',
                cweId: 'CWE-693',
                owaspCategory: 'A05:2021 Security Misconfiguration',
                severity: 'Medium',
                confidence: 'High',
                verificationStatus: 'Confirmed',
                verificationRationale: 'Confirmed directly from explicit `Content-Security-Policy` header string.',
                engine: 'Layer 2 — Application Security Context Analyzer',
                file: file.path,
                line: nodeLine(node),
                evidence: buildCodeEvidence(file, nodeLine(node), 'Layer 2 — Application Security Context Analyzer'),
                perspectives: getRulePerspectives('BE-SEC-HEADERS-WEAK-CSP'),
                userFriendlyExplanation:
                  'Your server sets a Content-Security-Policy header, but allows unsafe inline scripts, `eval()`, or wildcard external domains.',
                technicalExplanation: `Configured CSP directive permits unsafe execution: ${weakReason}.`,
                attackScenario: 'Injected scripts bypass CSP enforcement because unsafe directives are allowed.',
                potentialImpact: 'Ineffective browser XSS mitigation.',
                recommendedRemediation:
                  "Tighten `Content-Security-Policy` to remove `'unsafe-inline'`, `'unsafe-eval'`, and `*` from script directives.",
                verificationMethod: 'Verify response headers return a strict nonce- or hash-based CSP.',
                references: [
                  { standard: 'CWE', id: 'CWE-693', label: 'Protection Mechanism Failure' },
                  { standard: 'OWASP', id: 'A05:2021', label: 'Security Misconfiguration' },
                ],
                affectedComponents: ['HTTP Security Headers'],
              });
            }
          }

          if (headerName === 'x-frame-options' && /allowall|allow-from\s+\*/i.test(headerVal)) {
            detections.push({
              ruleId: 'BE-SEC-HEADERS-WEAK-FRAME',
              vulnFamily: 'weak-frame-options',
              sinkKey: `sec-header:weak-frame:line:${nodeLine(node)}`,
              title: 'Insecure X-Frame-Options Header Value Allows Arbitrary Framing',
              description: `Response sets \`X-Frame-Options: ${headerVal}\`, which does not prevent clickjacking.`,
              vulnerabilityCategory: 'Security Header Misconfiguration',
              cweId: 'CWE-1021',
              owaspCategory: 'A05:2021 Security Misconfiguration',
              severity: 'Low',
              confidence: 'High',
              verificationStatus: 'Confirmed',
              verificationRationale: 'Confirmed directly from explicit `X-Frame-Options` header assignment.',
              engine: 'Layer 2 — Application Security Context Analyzer',
              file: file.path,
              line: nodeLine(node),
              evidence: buildCodeEvidence(file, nodeLine(node), 'Layer 2 — Application Security Context Analyzer'),
              perspectives: getRulePerspectives('BE-SEC-HEADERS-WEAK-FRAME'),
              userFriendlyExplanation:
                'Setting `X-Frame-Options` to `ALLOWALL` lets malicious websites embed your app in a hidden iframe to trick users into clicking sensitive buttons.',
              technicalExplanation:
                '`ALLOWALL` is non-standard and permits cross-origin framing, exposing authenticated UI flows to clickjacking.',
              attackScenario:
                'An attacker embeds the authenticated settings page in a transparent iframe over a decoy button.',
              potentialImpact: 'Clickjacking leading to unintended user actions.',
              recommendedRemediation:
                "Set `X-Frame-Options: DENY` (or `SAMEORIGIN`) and CSP `frame-ancestors 'none'`.",
              verificationMethod: 'Confirm `X-Frame-Options` and CSP `frame-ancestors` reject third-party framing.',
              references: [{ standard: 'CWE', id: 'CWE-1021', label: 'Improper Restriction of Rendered UI Layers or Frames' }],
              affectedComponents: ['HTTP Security Headers'],
            });
          }
        }
      }

      // Detect Express route registrations: app.post('/path', ...middlewares, handler)
      if (
        callee?.type === 'MemberExpression' &&
        methodName &&
        ['get', 'post', 'put', 'patch', 'delete', 'all'].includes(methodName) &&
        args.length >= 2
      ) {
        const routePath = getStringValue(args[0]);
        if (routePath && routePath.startsWith('/')) {
          const routerVar = nodeText(src, callee.object as AstNode);
          const middlewareArgs = args.slice(1, -1);
          const handlerNode = args[args.length - 1];
          const middlewareText = middlewareArgs.map((m) => nodeText(src, m)).join(' ');
          const handlerName = handlerNode.type === 'Identifier' ? String(handlerNode.name) : handlerNode.type === 'MemberExpression' ? getMemberName(handlerNode) : null;
          const named = handlerName ? handlerNamed(handlerNode.type === 'MemberExpression' ? nodeText(src, handlerNode) : handlerName) : undefined;
          // `(req.session as any).user`
          const handlerText = (named?.text || nodeText(src, handlerNode)).replace(/\((req\.\w+)\s+as\s+\w+\)/g, '$1');

          const hasRouteCsrfMiddleware =
            routerHasCsrfInFile.has(routerVar) ||
            CSRF_CHECK.test(handlerText.replace(/\/\/.*$|\/\*[\s\S]*?\*\//gm, '')) ||
            /\b(?:csurf|csrfProtection|csrfMiddleware|doubleCsrfProtection|verifyCsrf|csrfCheck|validateCsrf)\b/i.test(
              middlewareText,
            );

          const hasOriginCheckInHandler =
            /req\.headers\.origin|req\.headers\.referer|req\.get\s*\(\s*['"](?:origin|referer)['"]/i.test(
              handlerText,
            ) && /(403|Forbidden|allowed|startsWith|===|!==)/i.test(handlerText);

          const guards = [...(routerGuards.get(routerVar) ?? []), ...middlewareArgs.map((m) => nodeText(src, m))];
          // No guard, no session setup in this file and no cookie identity read: there is no cookie to forge with.
          const noCookieHere = (guards.length === 0 && !readsIdentity(handlerText) && !/\breq\.(?:session|cookies|user)\b|\bisAuthenticated\b/.test(handlerText) &&
              !/express-session|cookie-session|cookie-parser|cookieParser|passport/.test(src));
          const bearerOnly =
            guards.some((g) => /passport\.authenticate\(\s*['"](?:jwt|bearer)|express-?jwt/i.test(g) || bearerGuards.has(g.replace(/\(.*$/s, '').split('.').pop()!)) ||
            (TOKEN_HEADER.test(handlerText) && !/req\.(?:cookies|session)/.test(handlerText)) ||
            noCookieHere;

          const identity = middlewareArgs.some((m) => guardIdentity(nodeText(src, m), true)) || (routerGuards.get(routerVar) ?? []).some((g) => guardIdentity(g, false))
            ? 'guard' : readsIdentity(handlerText) ? 'handler' : null;
          let mutationHint: string | null = null;
          // `app.all('/profile', ...)` answers a plain link too, unless the handler looks at the method.
          if (/^(?:get|all)$/.test(methodName) && !(methodName === 'all' && /\bmethod\b/.test(handlerText)) && !SIGN_IN_PATH.test(routePath) && !(bearerOnly && guards.length > 0) && !SECRET_PARAM.test(routePath) && (identity || !SECRET_LINK.test(routePath))) {
            mutationHint = steerableWrite(named?.src ?? src, named?.node ?? handlerNode, !!identity)
              // `user.addItem(item)`: association helpers of an ORM.
              ?? (/req\.(?:query|params)\b/.test(handlerText) && /\bdb\.|findOne|findByPk/.test(handlerText)
                // `const sheet = workbook.addWorksheet()`: a document made for the answer is not a record.
                ? [...handlerText.matchAll(/\b(\w+)\.add(?!EventListener|Trailers|Header)[A-Z]\w*\s*\(/g)].find(([, on]) => !new RegExp(`\\b${on}\\s*=\\s*(?:new\\b|\\w+\\.add[A-Z])`).test(handlerText))?.[0] ?? null : null);
          }

          routes.push({
            bearerOnly,
            noCookieHere,
            file,
            line: nodeLine(node),
            method: (methodName === 'all' ? 'get' : methodName) as RouteRegistration['method'],
            path: routePath,
            routerVar,
            hasRouteCsrfMiddleware,
            hasOriginCheckInHandler,
            handlerMutatesState: mutationHint !== null,
            identity,
            mutationHint: mutationHint ?? '',
          });
        }
      }
    });
  }

  // 3. Emit Application-Level Security Header findings (Task D)
  const coreHeaders = ['content-security-policy', 'x-content-type-options', 'x-frame-options'];
  const allConfiguredHeaders = new Set([...configuredHeadersGlobal, ...proxyConfiguredHeaders]);
  const missingCoreHeaders = coreHeaders.filter((h) => !allConfiguredHeaders.has(h));

  if (expressApps.length > 0 && !hasHelmetGlobal && missingCoreHeaders.length >= 2) {
    const primaryApp = expressApps[0];
    detections.push({
      ruleId: 'BE-SEC-HEADERS-MISSING',
      vulnFamily: 'missing-security-headers',
      sinkKey: 'sec-header:missing-express-middleware',
      title: 'Missing Express Security Header Middleware (Helmet / CSP / Frame Protection)',
      description: `Express application in "${primaryApp.file.path}" does not register \`helmet()\` or equivalent response headers (${missingCoreHeaders.join(', ')}) in the analyzed codebase.`,
      vulnerabilityCategory: 'Security Header Misconfiguration',
      cweId: 'CWE-693',
      owaspCategory: 'A05:2021 Security Misconfiguration',
      severity: 'Medium',
      confidence: 'Medium',
      verificationStatus: 'Needs Review',
      verificationRationale: hasProxyConfigFile
        ? 'No Express security-header middleware detected and inspected proxy config does not define core headers; verify if an external CDN or load balancer injects headers at runtime.'
        : 'No Helmet or custom security-header middleware found in analyzed Express files. Marked Needs Review because reverse proxies, CDNs, or cloud ingress layers outside the repository may add headers in production.',
      engine: 'Layer 2 — Application Security Context Analyzer',
      file: primaryApp.file.path,
      line: primaryApp.line,
      evidence: buildCodeEvidence(primaryApp.file, primaryApp.line, 'Layer 2 — Application Security Context Analyzer'),
      perspectives: getRulePerspectives('BE-SEC-HEADERS-MISSING'),
      userFriendlyExplanation:
        'Your Express server does not appear to send standard browser security headers (like `Content-Security-Policy`, `X-Content-Type-Options`, and `X-Frame-Options`). If your hosting proxy does not add them, browsers lose important defenses against XSS and clickjacking.',
      technicalExplanation:
        `Analyzed Express initialization and middleware stack without finding \`helmet()\` or custom settings for: ${missingCoreHeaders.join(', ')}. Static analysis cannot confirm headers injected by external reverse proxies or CDNs.`,
      attackScenario:
        'Without framing restrictions or content-type nosniff headers, an attacker embeds authenticated views in a clickjacking frame or abuses MIME sniffing.',
      potentialImpact: 'Reduced defense-in-depth against XSS, clickjacking, MIME confusion, and protocol downgrade.',
      recommendedRemediation:
        'Register `app.use(helmet())` early in the Express middleware chain and configure an explicit Content-Security-Policy tailored to your frontend assets.',
      remediationExample: {
        beforeLabel: 'Express security headers with Helmet',
        afterCode: `import helmet from 'helmet';\napp.use(helmet({\n  contentSecurityPolicy: {\n    directives: { defaultSrc: ["'self'"], scriptSrc: ["'self'"] },\n  },\n}));`,
      },
      verificationMethod:
        'Inspect live HTTP response headers with `curl -I https://your-app` to confirm `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options`, and `Strict-Transport-Security` are returned.',
      references: [
        { standard: 'CWE', id: 'CWE-693', label: 'Protection Mechanism Failure' },
        { standard: 'OWASP', id: 'A05:2021', label: 'Security Misconfiguration' },
        { standard: 'OWASP', id: 'ASVS-14.4', label: 'HTTP Security Headers Requirements' },
      ],
      affectedComponents: ['Express HTTP Middleware'],
    });
  }

  // 4. Emit Application-Level CSRF findings (Task C)
  const usesCookieAuth = hasCookieSessionMiddleware || hasCookieParserOrCookieAuth;
  // Cookies that are parsed or set but never read back sign nobody in.
  const isBearerOnlyApi = hasBearerAuth && !hasCookieSessionMiddleware && (!usesCookieAuth || !readsCookies);

  // 4a. State-changing GET routes (dangerous even when standard CSRF middleware exists, since CSRF middleware skips GET)
  for (const route of routes) {
    if (route.method === 'get' && route.handlerMutatesState) {
      detections.push({
        ruleId: 'BE-CSRF-STATE-CHANGING-GET',
        vulnFamily: 'csrf-state-changing-get',
        sinkKey: `csrf:get-mutation:${route.path}:line:${route.line}`,
        title: `State-Changing Operation Performed in HTTP GET Route (${route.path})`,
        description: `GET endpoint \`${route.path}\` executes a state-mutating operation (\`${route.mutationHint}\`), violating HTTP idempotency and bypassing standard CSRF protections.`,
        vulnerabilityCategory: 'Cross-Site Request Forgery (CSRF)',
        cweId: 'CWE-352',
        owaspCategory: 'A01:2021 Broken Access Control',
        severity: 'High',
        confidence: route.identity ? 'High' : 'Medium',
        verificationStatus: route.identity ? 'Strong Evidence' : 'Needs Review',
        verificationRationale: route.identity
          ? 'The `GET` handler identifies the caller from a cookie and writes what the link asks for. Standard CSRF middleware and `SameSite=Lax` cookies do not protect GET requests.'
          : 'The `GET` handler writes a record chosen by the link. No sign-in was seen on the route; confirm who may call it.',
        engine: 'Layer 2 — Application Security Context Analyzer',
        file: route.file.path,
        line: route.line,
        evidence: buildCodeEvidence(route.file, route.line, 'Layer 2 — Application Security Context Analyzer'),
        perspectives: getRulePerspectives('BE-CSRF-STATE-CHANGING-GET'),
        userFriendlyExplanation:
          'A `GET` link or image tag on another website can silently trigger this endpoint in a logged-in user’s browser, causing unwanted deletions or updates.',
        technicalExplanation:
          'HTTP GET requests are considered safe and idempotent; browsers send `SameSite=Lax` cookies on top-level GET navigations, and CSRF middleware explicitly exempts GET requests.',
        attackScenario:
          `An attacker embeds \`<img src="https://target.app${route.path}">\` or tricks a logged-in user into visiting a link that triggers the mutation.`,
        potentialImpact: 'Unauthorized state changes, data deletion, or account modifications triggered cross-site.',
        recommendedRemediation:
          'Convert state-changing operations to `POST`, `PUT`, `PATCH`, or `DELETE` and enforce CSRF token validation on all cookie-authenticated mutations.',
        verificationMethod: 'Confirm the endpoint rejects GET requests and requires POST/DELETE with a valid CSRF token.',
        references: [
          { standard: 'CWE', id: 'CWE-352', label: 'Cross-Site Request Forgery (CSRF)' },
          { standard: 'OWASP', id: 'A01:2021', label: 'Broken Access Control' },
        ],
        affectedComponents: [`Route: GET ${route.path}`],
      });
    }
  }

  for (const r of routes) {
    if (r.identity || (r.bearerOnly && !r.noCookieHere) || !behindGuard.some((g) => g.from && r.file.path.replace(/(?:\/index)?\.[cm]?[jt]s$/, '').endsWith(g.from))) continue;
    r.identity = 'guard';
    r.bearerOnly = false;
  }

  // 4b. Unwired / misconfigured CSRF middleware (token generated or library imported, or registered after mutation routes)
  // Routes mounted by test suites are not deployed, so CSRF rules do not apply to them.
  const deployedRoutes = routes.filter(
    (r) => !/(?:^|\/)(?:tests?|__tests__|specs?)\/|\.(?:test|spec)\.[cm]?[jt]sx?$/.test(r.file.path),
  );
  const mutationRoutes = deployedRoutes.filter((r) => r.method !== 'get');
  if (usesCookieAuth && !isBearerOnlyApi && mutationRoutes.length > 0) {
    // Check for CSRF registered AFTER routes in the same file
    for (const route of mutationRoutes) {
      const csrfLine = globalCsrfMinLineByFile.get(`${route.file.path}::${route.routerVar}`);
      if (csrfLine !== undefined && route.line < csrfLine && !route.hasRouteCsrfMiddleware && !route.hasOriginCheckInHandler && !route.bearerOnly) {
        detections.push({
          ruleId: 'BE-CSRF-MISCONFIGURED',
          vulnFamily: 'csrf-middleware-order',
          sinkKey: `csrf:late-middleware:${route.method}:${route.path}:line:${route.line}`,
          title: `CSRF Middleware Registered After State-Changing Route (${route.method.toUpperCase()} ${route.path})`,
          description: `Route \`${route.method.toUpperCase()} ${route.path}\` at line ${route.line} is mounted before CSRF protection middleware at line ${csrfLine}.`,
          vulnerabilityCategory: 'Cross-Site Request Forgery (CSRF)',
          cweId: 'CWE-352',
          owaspCategory: 'A01:2021 Broken Access Control',
          severity: 'High',
          confidence: 'High',
          verificationStatus: 'Strong Evidence',
          verificationRationale: 'AST verified Express route registration precedes `app.use(csrf...)` in middleware execution order.',
          engine: 'Layer 2 — Application Security Context Analyzer',
          file: route.file.path,
          line: route.line,
          evidence: buildCodeEvidence(route.file, route.line, 'Layer 2 — Application Security Context Analyzer'),
          perspectives: getRulePerspectives('BE-CSRF-MISCONFIGURED'),
          userFriendlyExplanation:
            'Express runs middleware in top-to-bottom order. Because this route is defined before your CSRF middleware, incoming requests reach it without CSRF verification.',
          technicalExplanation:
            'Express matches routes sequentially; middleware registered later in the file does not execute for earlier handlers.',
          attackScenario:
            'A malicious site submits a cross-origin form to the early-mounted route, bypassing the CSRF middleware mounted below it.',
          potentialImpact: 'Unauthorized state-changing actions executed under a victim’s authenticated session.',
          recommendedRemediation:
            'Mount CSRF protection middleware after session/cookie middleware and strictly BEFORE all state-changing route handlers.',
          verificationMethod: 'Submit a POST request without a CSRF token and confirm HTTP 403 is returned.',
          references: [{ standard: 'CWE', id: 'CWE-352', label: 'Cross-Site Request Forgery (CSRF)' }],
          affectedComponents: [`Route: ${route.method.toUpperCase()} ${route.path}`],
        });
      }
    }

    // Check for cookie-authenticated mutation routes with NO global or local CSRF protection
    const sameSiteOnly = hasSameSiteSession || (authCookiesSameSite === true && !hasCookieSessionMiddleware);
    if (!hasGlobalCsrfMiddleware && !hasGlobalOriginRefererCheck && !(sameSiteOnly && !hasSameSiteNoneCookie)) {
      // Without an identity that the browser attaches there is nothing to forge.
      const unprotectedMutations = mutationRoutes.filter(
        (r) => !r.hasRouteCsrfMiddleware && !r.hasOriginCheckInHandler && !r.bearerOnly && r.identity && !SIGN_IN_PATH.test(r.path),
      );

      if (unprotectedMutations.length > 0) {
        // Emit one clear, representative finding per file containing unprotected cookie-authenticated mutation routes
        const byFile = new Map<string, RouteRegistration[]>();
        for (const r of unprotectedMutations) {
          const list = byFile.get(r.file.path) || [];
          list.push(r);
          byFile.set(r.file.path, list);
        }

        for (const [, fileRoutes] of byFile.entries()) {
          // The change a victim would mind most.
          const guarded = fileRoutes.filter((r) => r.identity === 'guard');
          const first = (guarded.length ? guarded : fileRoutes).find((r) => /passw|(?:change|update|edit|new)\w*[-_/]?e-?mail|transfer|payment|withdraw/i.test(r.path)) ?? guarded[0] ?? fileRoutes[0];
          const routeSummary = fileRoutes
            .slice(0, 4)
            .map((r) => `${r.method.toUpperCase()} ${r.path}`)
            .join(', ');
          const isExplicitSessionAuth = hasCookieSessionMiddleware || hasSameSiteNoneCookie || Boolean(csrfTokenGeneratedAt);
          const unwiredNote =
            csrfImportedButUnwired || csrfTokenGeneratedAt
              ? ' A CSRF library or token helper was detected, but no validation middleware is wired into the Express request pipeline.'
              : '';

          detections.push({
            ruleId: 'BE-CSRF-MISSING',
            vulnFamily: 'csrf-protection-missing',
            sinkKey: `csrf:missing:${first.file.path}`,
            title: `Missing CSRF Protection on Cookie-Authenticated State-Changing Route(s) (${routeSummary})`,
            description: `Application uses cookie/session authentication with state-changing route(s) (${routeSummary}) but no CSRF validation middleware or Origin/Referer verification was detected.${unwiredNote}`,
            vulnerabilityCategory: 'Cross-Site Request Forgery (CSRF)',
            cweId: 'CWE-352',
            owaspCategory: 'A01:2021 Broken Access Control',
            severity: hasSameSiteNoneCookie ? 'High' : isExplicitSessionAuth ? 'High' : 'Medium',
            // The absence of a token is not proof: browsers default to SameSite=Lax and a gateway may check the origin.
            confidence: 'Medium',
            verificationStatus: 'Needs Review',
            verificationRationale: isExplicitSessionAuth
              ? `AST confirmed cookie/session authentication middleware and ${fileRoutes.length} state-changing route(s) without CSRF validation middleware.${unwiredNote}`
              : 'Cookie usage and state-changing routes detected without visible CSRF middleware; confirm whether CSRF tokens or Origin checks are enforced in an external gateway or shared router.',
            engine: 'Layer 2 — Application Security Context Analyzer',
            file: first.file.path,
            line: first.line,
            evidence: buildCodeEvidence(first.file, first.line, 'Layer 2 — Application Security Context Analyzer'),
            perspectives: getRulePerspectives('BE-CSRF-MISSING'),
            userFriendlyExplanation:
              'Because your server authenticates users with browser cookies, any malicious website can submit hidden forms to your state-changing routes unless you require an anti-CSRF token or strict Origin validation.',
            technicalExplanation:
              `Browsers automatically attach session cookies to cross-site POST/form requests. Analyzed ${fileRoutes.length} state-changing route(s) (${routeSummary}) without detecting CSRF token verification (\`csrf-csrf\`, \`csurf\`, \`lusca\`) or Origin/Referer validation.${unwiredNote}`,
            attackScenario:
              `An attacker hosts an auto-submitting HTML form targeting \`${first.method.toUpperCase()} ${first.path}\`; when a logged-in user visits the page, their browser attaches their session cookie and performs the action.`,
            potentialImpact:
              'Unauthorized account changes, financial transfers, privilege edits, or record deletions performed under a victim’s session.',
            recommendedRemediation:
              'Add synchronizer-token or double-submit-cookie CSRF protection (e.g., `csrf-csrf` doubleCsrfProtection) before state-changing routes, set session cookies with `SameSite=Lax` or `Strict`, and validate `Origin`/`Referer` headers on sensitive endpoints.',
            remediationExample: {
              beforeLabel: 'Express CSRF middleware',
              afterCode: `import { doubleCsrf } from 'csrf-csrf';\nconst { doubleCsrfProtection } = doubleCsrf({ getSecret: () => process.env.CSRF_SECRET!, cookieName: '__Host-psifi.x-csrf-token' });\napp.use(doubleCsrfProtection);`,
            },
            verificationMethod:
              'Replay a cookie-authenticated POST request without the CSRF token or from a different Origin and verify the server responds with HTTP 403.',
            references: [
              { standard: 'CWE', id: 'CWE-352', label: 'Cross-Site Request Forgery (CSRF)' },
              { standard: 'OWASP', id: 'A01:2021', label: 'Broken Access Control' },
              { standard: 'OWASP', id: 'ASVS-4.2.2', label: 'Anti-CSRF Defense for Cookie-Authenticated Requests' },
            ],
            affectedComponents: fileRoutes.slice(0, 5).map((r) => `Route: ${r.method.toUpperCase()} ${r.path}`),
          });
        }
      }
    }
  }

  return { detections, filesAnalyzed };
}
