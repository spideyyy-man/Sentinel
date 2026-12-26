/** JS/TS rules about what a server believes from a browser: tokens, stored passwords, cookies sent cross-site. */
import { getMemberName, getStringValue, nodeLine, nodeText, walkAst, type AstNode } from './astParser';
import { isInSignOut } from './extendedRules';
import { args, isFunction, keyName, report, type Parsed } from './jsSecurityRules';
import type { RawDetection } from './layer1ConfigSecrets';

const HEADER_KEY = /(?:header|decoded(?:\.header)?|protectedHeader)\??\.(?:jku|x5u|x5c|jwk)\b/i;

export function browserTrust(p: Parsed, out: RawDetection[], sameSiteSession: boolean) {
  jwtTrust(p, out);
  passwordCompare(p, out);
  cookieWriteHandler(p, out);
  if (!sameSiteSession) websocketOrigin(p, out);
}

/** A call up to its closing bracket. */
function callText(code: string): string {
  let depth = 0;
  for (let i = 0; i < code.length; i++) {
    if (code[i] === '(') depth++;
    else if (code[i] === ')' && --depth === 0) return code.slice(0, i + 1);
  }
  return code;
}

/** The session cookie is SameSite, set where the middleware is made or in the helper that builds its options. */
export function sessionCookieIsSameSite(files: { content: string }[]): boolean {
  const sameSite = /sameSite\s*:\s*(?:['"](?:strict|lax)['"]|true)/i;
  return files.some(({ content }) => [...content.matchAll(/\b(?:session|cookieSession|expressSession)\s*\(\s*\{/g)].some((m) => {
    const options = callText(content.slice(m.index, m.index + 2000).replace(/(?<!:)\/\/.*$/gm, ''));
    if (sameSite.test(options)) return true;
    const helper = /\bcookie\s*:\s*(\w+)/.exec(options)?.[1];
    const made = helper && new RegExp(`(?:\\bfunction\\s+|\\b(?:const|let|var)\\s+)${helper}\\b[\\s\\S]{0,600}`);
    // A lax cookie still travels with a link, so options kept elsewhere only settle it when they say strict.
    return !!made && files.some((f) => /sameSite\s*:\s*['"]strict['"]/i.test(made.exec(f.content)?.[0] ?? ''));
  }));
}

/**
 * `app.use(cors({ origin: (o, cb) => listed(o) ? cb(null, true) : cb(new Error('…')) }))`: the error ends the request
 * before any handler. `cb(null, false)` only leaves the header out, and the handler still runs.
 */
export function corsRefusesForeign(files: { content: string }[]): boolean {
  return files.some(({ content }) => {
    const code = content.replace(/(?<!:)\/\/.*$/gm, '');
    return [...code.matchAll(/\b(?:app|server|api)\.use\(\s*cors\(\s*(?:(\w+)|\{)/g)].some((m) => {
      // Routes registered earlier have answered by then.
      if (/\b(?:app|server|api)\.(?:post|put|patch|delete)\(/.test(code.slice(0, m.index))) return false;
      const at = m[1] ? code.search(new RegExp(`\\b${m[1]}\\b(?:\\s*:\\s*[\\w.]+)?\\s*=\\s*\\{`)) : m.index;
      const origin = at < 0 ? null : /\borigin\s*(?::\s*(?:async\s+)?(?:function\s*\w*\s*)?)?\(([^)]*)\)[^{]{0,20}\{([\s\S]{0,900})/.exec(code.slice(at, at + 1200));
      const answer = origin?.[1].split(',')[1]?.trim().match(/^\w+/)?.[0];
      return !!answer && /\b(?:indexOf|includes|has|some|test|find)\(|===?/.test(origin![2]) &&
        new RegExp(`\\b${answer}\\(\\s*new\\s+\\w*Error\\(`).test(origin![2]);
    });
  });
}

/** Server-side sessions that no code ever removes, in a project whose logout only clears the cookie. */
export function logoutKeepsSession(parsed: Parsed[], out: RawDetection[]) {
  const all = parsed.map((p) => p.code).join('\n');
  const stores = (code: string) => /\binsert\s+into\s+["'`]?\w*sessions?\b|\bsessions\.set\(|\bsessions\[[^\]]+\]\s*=(?!=)/i.test(code);
  const removes = (code: string) => /\bdelete\s+from\s+["'`]?\w*sessions?\b|\bupdate\s+["'`]?\w*sessions?\b|\bsessions?\.(?:delete|clear|remove|destroy)|\bdelete\s+\w*sessions\[|\btruncate\b|(?:delete|destroy|remove|revoke|invalidate|end)\w*Session/i.test(code);
  for (const p of parsed) {
    // A file that creates the sessions itself is a whole app; otherwise the store may be anywhere in the project.
    const code = stores(p.code) ? p.code : all;
    if (!stores(code) || removes(code)) continue;
    walkAst(p.ast, (n) => {
      if (n.type !== 'CallExpression' || !/^(?:get|post|delete|all)$/.test(getMemberName(n.callee as AstNode) ?? '')) return;
      const [path, ...rest] = args(n);
      const handler = rest[rest.length - 1];
      if (!path || !/\/(?:log|sign)-?_?(?:out|off)$/i.test(getStringValue(path) ?? '') || !handler || !isFunction(handler)) return;
      if (/\.clearCookie\(/.test(nodeText(p.code, handler))) report(p, 'BE-LOGOUT-SESSION-KEPT', n, out);
    });
  }
}

function jwtTrust(p: Parsed, out: RawDetection[]) {
  if (!/jwt|jose|jsonwebtoken|token/i.test(p.code)) return;
  const simple = /['"]jwt-simple['"]/.test(p.code);
  const library = /['"](?:jsonwebtoken|express-jwt|passport-jwt)['"]/.test(p.code);
  walkAst(p.ast, (n) => {
    // An option object that allows "none" or skips expiry is weak wherever it ends up.
    if (library && n.type === 'ObjectProperty' && /^(?:ignoreExpiration\s*:\s*true|algorithms\s*:\s*\[[^\]]*["'`]none["'`])/i.test(nodeText(p.code, n)) &&
      !(keyName(n) === 'ignoreExpiration' && isInSignOut(p.code, n.start!))) {
      report(p, 'BE-JWT-WEAK-OPTIONS', n, out);
    }
    if (n.type === 'CallExpression') {
      const callee = nodeText(p.code, n.callee as AstNode);
      const [, , third, fourth] = args(n);
      // jsonwebtoken reads `algorithms`; `algorithm` is silently ignored by verify().
      if (/^(?:jwt|jsonwebtoken)\.verify$/.test(callee) && third?.type === 'ObjectExpression') {
        const names = ((third.properties as AstNode[]) ?? []).map((x) => (x.type === 'ObjectProperty' ? keyName(x) : '...'));
        if (names.includes('algorithm') && !names.includes('algorithms') && !names.includes('...')) report(p, 'BE-JWT-WEAK-OPTIONS', n, out);
      }
      // jwt-simple takes the algorithm from the token unless the fourth argument names one.
      if (simple && /^(?:decode|jwt\.decode)$/.test(callee) && third && (!fourth || /\balg\b/.test(nodeText(p.code, fourth)))) {
        report(p, 'BE-JWT-TOKEN-TRUSTED', n, out);
      }
    }
    if (n.type === 'IfStatement' && /\balg\b[^&|]*===?\s*['"`]none['"`]|['"`]none['"`]\s*===?[^&|]*\balg\b/i.test(nodeText(p.code, n.test as AstNode))) {
      const then = nodeText(p.code, n.consequent as AstNode);
      if (/\breturn\b(?!\s*(?:;|false|null|undefined))/.test(then) && !/\bthrow\b/.test(then)) report(p, 'BE-JWT-TOKEN-TRUSTED', n, out);
    }
    if (!isFunction(n)) return;
    const body = nodeText(p.code, n);
    // A verifying function that takes its key from the token, with no list of trusted keys or URLs.
    if (!/verify|importJWK|importX509|X509Certificate|createPublicKey/i.test(body) || /(?:includes|has|indexOf|test)\([^)]*\b(?:jku|x5u|x5c|jwk)\b|\.(?:jku|x5u)\s*[!=]==?\s*[\w'"`]/.test(body)) return;
    // Point at the last read: earlier ones are presence checks, the last is where the key is used.
    let used: AstNode | undefined;
    walkAst(n.body as AstNode, (m) => {
      if (/MemberExpression$/.test(m.type) && HEADER_KEY.test(nodeText(p.code, m)) && /\.(?:jku|x5u|x5c|jwk)$/.test(nodeText(p.code, m))) used = m;
    });
    if (used) report(p, 'BE-JWT-TOKEN-TRUSTED', used, out);
  });
}

/** `user.password == input` or `md5(user.password) == input`. */
function passwordCompare(p: Parsed, out: RawDetection[]) {
  const request = /^(?:req|request|ctx\.request)\.(?:body|query)\b/;
  const fromRequest = new Set<string>();
  walkAst(p.ast, (n) => {
    if (n.type !== 'VariableDeclarator' || !n.init || !request.test(nodeText(p.code, n.init as AstNode))) return;
    const id = n.id as AstNode;
    if (id.type === 'ObjectPattern') for (const x of (id.properties as AstNode[]) ?? []) fromRequest.add(String((x.value as AstNode | undefined)?.name));
    else fromRequest.add(String(id.name));
  });
  const stored = (text: string) => !/^(?:req|request|ctx|this|body|input|form|data|values|args|params)\b/.test(text) && /^(?:(?:md5|sha1|sha256)\(\s*)?[\w$]+(?:\[\d+\])?(?:\.dataValues)?\.(?:password|passwd|password_?[Hh]ash)\s*\)?$/.test(text);
  walkAst(p.ast, (n) => {
    if (n.type !== 'BinaryExpression' && n.type !== 'LogicalExpression') return;
    if (!/^[=!]==?$/.test(String(n.operator))) return;
    const [left, right] = [n.left as AstNode, n.right as AstNode];
    const [l, r] = [nodeText(p.code, left), nodeText(p.code, right)];
    const input = (text: string) => request.test(text) || fromRequest.has(text);
    if ((stored(l) && input(r)) || (stored(r) && input(l))) report(p, 'BE-PASSWORD-COMPARE', n, out);
  });
}

/** Next.js API routes have no middleware chain: the handler itself is the whole check. */
function cookieWriteHandler(p: Parsed, out: RawDetection[]) {
  if (!/(?:^|\/)pages\/api\//.test(p.path) || !/\breq\.cookies\b|getCookie\(|parse\(\s*req\.headers\.cookie/.test(p.code)) return;
  if (/csrf|xsrf|headers(?:\.origin|\.referer|\[\s*['"](?:origin|referer))|sameSite|getServerSession|next-auth/i.test(p.code)) return;
  if (!/\b(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b|\.(?:create|insert\w*|update\w*|delete\w*|destroy|save)\s*\(/i.test(p.code)) return;
  if (!/\b(?:req|request)\.method\s*[!=]==?\s*['"](?:POST|PUT|PATCH|DELETE)['"]/.test(p.code)) return;
  let reported = false;
  walkAst(p.ast, (n) => {
    if (reported || !/^(?:Optional)?MemberExpression$/.test(n.type) || !/^(?:req|request)\.cookies\b|^(?:req|request)\.headers\.cookie$/.test(nodeText(p.code, n))) return;
    reported = true;
    report(p, 'BE-CSRF-COOKIE-HANDLER', n, out);
  });
}

function websocketOrigin(p: Parsed, out: RawDetection[]) {
  // Socket.IO applies `cors` to polling only, but a project that sets it has thought about origins.
  const socketIo = /['"]socket\.io['"]/.test(p.code) && !/allowRequest|\borigins?\b/i.test(p.code.replace(/\/\/.*$|\/\*[\s\S]*?\*\//gm, ''));
  walkAst(p.ast, (n) => {
    if (n.type !== 'CallExpression') return;
    const use = getMemberName(n.callee as AstNode) === 'use' ? args(n)[0] : undefined;
    if (socketIo && use && isFunction(use) && /(?:handshake|request)\.headers\.cookie\b/.test(nodeText(p.code, use))) report(p, 'BE-WEBSOCKET-ORIGIN', n, out, nodeLine(use));
    if (getMemberName(n.callee as AstNode) !== 'on') return;
    const [event, handler] = args(n);
    if (!event || getStringValue(event) !== 'upgrade' || !handler || !isFunction(handler)) return;
    const body = nodeText(p.code, handler);
    if (/headers\.cookie|\.session\b/.test(body) && !/origin/i.test(body.replace(/\/\/.*$|\/\*[\s\S]*?\*\//gm, ''))) report(p, 'BE-WEBSOCKET-ORIGIN', n, out);
  });
}
