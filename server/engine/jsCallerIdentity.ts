/**
 * Whether the application knows who it is talking to: a login remembered as a plain name in a cookie, sockets nobody
 * signs in on, a token for whoever is named, a password changed without the old one.
 */
import { getMemberName, getStringValue, nodeLine, nodeText, walkAst, type AstNode } from './astParser';
import { isNotShipped } from './filePurpose';
import { namedFunctions, uncommented } from './jsAccountFlows';
import { args, isFunction, report, type Parsed } from './jsSecurityRules';
import type { RawDetection } from './layer1ConfigSecrets';

type Fn = ReturnType<typeof namedFunctions>[number];
const CLIENT_FILE = /\.(?:jsx|tsx)$|(?:^|\/)(?:client|frontend|public|components)\//i;
const SIGNS_IN = /passw/i;

/** The names under which a cookie says who somebody is; `last_user` or `remembered_email` fill in a form. */
const IDENTITY_COOKIE = /(?:^|[_-])(?:user|uid|account|session|auth|login|logged|admin|role|member|customer)|(?:User|Session|Auth|Login|Admin|Role|Id)(?:$|[A-Z])/;
const FOR_THE_FORM = /remember|last|recent|lang|theme|csrf|consent|cart|refresh/i;
/** `user.username`, `String(row.id)`, `JSON.stringify({ id: user.id, role })`: a value anybody can write down. */
const PLAIN_IDENTITY = /^(?:String\(|`\$\{)?(?:(?!sess|token)\w+\??\.|\w+\[0\]\??\.)*(?:user_?name|user_?id|e?mail|_id|id|uid|role|login|is_?admin)(?:\.toString\(\))?[)}`]*$/i;
const PLAIN_OBJECT = /^(?:JSON\.stringify|encodeURIComponent)\(\s*(?:\{[^{}]*\b(?:user_?name|user_?id|id|e?mail|role)\b[^{}]*\}|(?:user|account|member)\w*)\s*\)$/i;
const PROVEN = /unsign|\bverify\w*\(|hmac|decrypt|decipher|\bjwt\b|timingSafe|findSession|sessions?\s*[[.]/i;

function plainCookieIdentity(files: Parsed[], out: RawDetection[]): void {
  const set: { p: Parsed; name: string; node: AstNode }[] = [];
  for (const p of files) {
    if (!/cookie/i.test(p.code)) continue;
    walkAst(p.ast, (n) => {
      if (n.type !== 'CallExpression') return;
      const callee = nodeText(p.code, n.callee as AstNode).replace(/\s+/g, '');
      // Express and Fastify, Koa and Next.js, Hono.
      const at = /(?:^|\.)setCookie$/.test(callee) && args(n).length > 2 && !getStringValue(args(n)[0]) ? 1 : 0;
      if (!at && !/(?:^|\.)(?:cookie|setCookie)$|cookies(?:\(\)\)?)?\.set$|cookieStore\.set$/i.test(callee)) return;
      const [name, value, options] = args(n).slice(at);
      const text = value ? nodeText(p.code, value) : '';
      const key = getStringValue(name);
      if (!key || !IDENTITY_COOKIE.test(key) || FOR_THE_FORM.test(key) || !(PLAIN_IDENTITY.test(text) || PLAIN_OBJECT.test(text)) || /\bsigned\s*:\s*true/.test(nodeText(p.code, options))) return;
      set.push({ p, name: key, node: n });
    });
  }
  for (const c of set) {
    const name = c.name.replace(/\W/g, '\\$&');
    const read = `(?:\\bcookies\\??(?:\\.${name}\\b|\\??\\.?\\[\\s*['"]${name}['"]\\s*\\])|(?:\\bcookies\\(\\)\\)?|\\bcookies|cookieStore)\\??\\.get\\(\\s*['"]${name}['"]\\s*\\)(?:\\??\\.value)?|\\bgetCookie\\(\\s*\\w+\\s*,\\s*['"]${name}['"]\\s*\\))`;
    const believed = files.some((p) => {
      let found = false;
      if (new RegExp(name).test(p.code)) walkAst(p.ast, (fn) => {
        if (found || !isFunction(fn)) return;
        const text = uncommented(nodeText(p.code, fn));
        const taken = new RegExp(`\\b(?:const|let|var)\\s+(\\w+)\\s*=\\s*[^;\\n]*${read}|\\{[^{}]*?\\b${name}\\b(?:\\s*:\\s*(\\w+))?[^{}]*\\}\\s*=\\s*[\\w.]*\\bcookies\\b`).exec(text);
        if ((!taken && !new RegExp(read).test(text)) || PROVEN.test(text)) return;
        const held = `(?:${read}${taken ? `|\\b${taken[1] ?? taken[2] ?? name}\\b` : ''})`;
        // It becomes the caller, or picks the caller's records, or opens the door.
        found = new RegExp(`\\b(?:req|request|ctx|ctx\\.state|res\\.locals|c)\\.(?:user\\w*|current\\w*|auth\\w*|account|session\\.\\w+)\\s*=(?!=)[^;\\n]*${held}`).test(text)
          || new RegExp(`\\bWHERE\\b[^;]*${held}|\\.(?:find\\w*|query|get|execute|first)\\([^;]*${held}`).test(text)
          || (new RegExp(`if\\s*\\(\\s*!\\s*${held}`).test(text) && /\b40[13]\b|unauthori[sz]ed|redirect\(/i.test(text));
      });
      return found;
    });
    if (believed) report(c.p, 'BE-COOKIE-IDENTITY', c.node, out);
  }
}

/** `io.on('connection', ...)` that passes on or stores what anybody sends, in an application whose users have passwords. */
function openSockets(files: Parsed[], functions: Fn[], out: RawDetection[]): void {
  const server = files.filter((p) => !CLIENT_FILE.test(p.path) && !isNotShipped(p.path));
  if (!server.some((p) => /passw\w*/i.test(uncommented(p.code)) && /sign-?in|log-?in|authenticate/i.test(p.code))) return;
  const wired = server.filter((p) => /\.on\(\s*['"]connection['"]|@WebSocketGateway/.test(p.code));
  const about = wired.map((p) => uncommented(p.code)).join('\n');
  if (/\.use\(\s*(?:async\s*)?\(?\s*(?:socket|\w+)\s*,\s*next|\bio\w*\.use\(|handshake|verifyClient|handleUpgrade|allowRequest|\bsocket\.(?:request\.(?:session|user)|user\b|data\.user)|\b(?:verify|decode|authenticate|auth\w*Socket)\w*\(|\bjwt\b|@UseGuards|authorization|\breq(?:uest)?\.(?:headers|url|session)/i.test(about)) return;
  // `io.engine.use(session)`, a guard for every socket set up elsewhere.
  if (server.some((p) => /\bio\w*(?:\.engine|\.of\([^)]*\)|\.sockets)?\.use\(|IoAdapter|socketAuth|handshake/i.test(p.code))) return;
  for (const p of wired) {
    walkAst(p.ast, (n) => {
      const gateway = n.type === 'ClassDeclaration' && ((n.decorators as AstNode[]) ?? []).some((d) => /^@WebSocketGateway/.test(nodeText(p.code, d)));
      if (!gateway && (n.type !== 'CallExpression' || getMemberName(n.callee as AstNode) !== 'on' || getStringValue(args(n)[0]) !== 'connection')) return;
      const handler = args(n)[1];
      const body = uncommented(gateway ? nodeText(p.code, n) : handler && !isFunction(handler) ? functions.find((f) => f.name === nodeText(p.code, handler))?.text ?? '' : nodeText(p.code, handler));
      // What one visitor sends reaches the others or the database under any name: a message, not a cursor position.
      const events = [...body.matchAll(/(?:\.on\(\s*['"](\w[\w:. -]*)['"]\s*,\s*(?:async\s*)?(?:function\s*)?\(?\s*(\w+|\{[^{}]*\})|@SubscribeMessage\(\s*['"](\w[\w:. -]*)['"]\s*\)[^{]*?\(\s*(?:@\w+\([^)]*\)\s*)?(\w+))/g)].filter((m) => /messa?ge|msg|chat|send|user|order|transfer|note/i.test(m[1] ?? m[3]));
      if (!events.some((m) => {
        const names = (m[2] ?? m[4]).replace(/[{}\s]/g, '').split(',').map((x) => x.split(/[:=]/).pop()).filter(Boolean).join('|');
        return new RegExp(`(?:emit|send|push|create|insert\\w*|save|query|broadcast\\w*)\\([^;]*\\b(?:${names})\\b`).test(body.slice(m.index + m[0].length));
      })) return;
      report(p, 'BE-SOCKET-NO-AUTH', n, out);
      return false;
    });
  }
}

const CALLER = /\b(?:req|request|ctx|c)\)?\??\.(?:state\.)?(?:user|session|auth)\b|\bget\w*(?:User|Session)\w*\(|\bcurrentUser\b|@(?:CurrentUser|GetUser|User|AuthUser)\(|\bsession\.user\b/;
const CHANGES_OWN = /(?:chang|updat|edit|sav|new|set)e?[\w/-]*pass(?:word)?|pass(?:word)?[/_-]?(?:chang|updat|edit)/i;
const NOT_THE_OWNER = /reset|forgot|recover|first|initial|invite|admin|setup|token|verif|hash|valid/i;
const STORES_PASSWORD = /\bSET\s+[^;]*\bpassw\w*\s*=|\.passw\w*\s*=(?!=)|(?:update\w*|save|findByIdAnd\w+|findOneAnd\w+)\(\s*[^;]*\bpassw\w*\s*[:,}]/i;
const ASKS_OLD = /(?:old|current|existing|previous|present|actual|confirm_?identity)_?-?(?:pass|pwd|pw\b)|pass(?:word)?_?(?:old|current)|\bcompare(?:Sync)?\(|\bverify\w*\(|\b(?:check|valid|match)\w*Pass|\b(?:otp|totp|mfa|reauth\w*|step_?up)\b/i;

/** A signed-in browser left open for a minute is enough to take the account for good. */
function unconfirmedPasswordChange(files: Parsed[], functions: Fn[], out: RawDetection[]): void {
  const byName = new Map(functions.map((f) => [f.name, f]));
  for (const f of functions) {
    if (CLIENT_FILE.test(f.p.path) || !CHANGES_OWN.test(f.name) || NOT_THE_OWNER.test(f.name)) continue;
    const head = f.p.code.slice(f.node.start! - 400, f.node.start!).split('\n').slice(-2).join('\n');
    if (!CALLER.test(f.text) || /\brole\b|is_?admin/i.test(f.text)) continue;
    const reached = f.text + [...f.text.matchAll(/\b(\w+)\(/g)].map((m) => byName.get(m[1])).filter((g) => g && g !== f && g.text.length < 6000).map((g) => g!.text).join('\n');
    if (!STORES_PASSWORD.test(reached) || ASKS_OLD.test(reached + head)) continue;
    // Whose account it is comes from the session, not from the request: anything else is a different weakness.
    if (/\b(?:req|request|ctx)\.(?:params|query)\b/.test(f.text) || files.some((p) => p === f.p && /(?:old|current)_?-?pass/i.test(uncommented(p.code)))) continue;
    if (functions.some((g) => g !== f && g.p === f.p && g.node.start! > f.node.start! && g.node.end! <= f.node.end! && CHANGES_OWN.test(g.name))) continue;
    report(f.p, 'BE-PASSWORD-CHANGE-UNCONFIRMED', f.node, out, nodeLine(f.node) + f.text.slice(0, Math.max(f.text.search(STORES_PASSWORD), 0)).split('\n').length - 1);
  }
}

const ENTRY = /(?:^|[/_-])(?:auth\w*|tokens?|log-?_?in|sign-?_?in|sessions?)\/?$/i;
const ISSUES = /\b(?:(?:jwt|jsonwebtoken)\.sign|(?:make|create|issue|generate|sign|build|mint)\w*(?:Jwt|JWT|Token)\w*)\(([^;]*)|\breq\.session\.\w*(?:user|uid)\w*\s*=(?!=)([^;\n]*)/g;
const CREDENTIAL = /pass(?!port\.initialize)|\bpwd\b|\bpin\b|otp|secret_?key|credential|signature|\bcode\b|grant|refresh|cookie|authorization|bearer|\bverify|\bcompare|google|github|oauth|\bsaml|ldap|webauthn|\bhook|magic|\breq\.(?:user|headers)\b|NODE_ENV|api_?key/i;

/** `/token?user=alice` answers with a token for alice. */
function tokenForAnyone(functions: Fn[], out: RawDetection[]): void {
  const byName = new Map(functions.map((f) => [f.name, f]));
  for (const f of functions) {
    if (CLIENT_FILE.test(f.p.path) || !f.name.startsWith('/') || !ENTRY.test(f.name)) continue;
    const named = new Set<string>();
    for (const m of f.text.matchAll(/\b(\w+)\s*(?::[^=\n]+)?=\s*(?:String\(\s*)?(?:req|request|ctx(?:\.request)?)\.(?:body|query|params)\.(?:user\w*|e?mail|name|login|id|sub)\b/gi)) named.add(m[1]);
    for (const m of f.text.matchAll(/\{([^{}]*)\}\s*(?::[^=\n]+)?=\s*(?:await\s+)?(?:req|request|ctx(?:\.request)?)\.(?:body|query|params|json\(\))/g)) for (const part of m[1].split(',')) if (/^\s*(?:user\w*|e?mail|login|name)\b/i.test(part)) named.add(part.split('=')[0].split(':').pop()!.trim());
    for (let round = 0; round < 2; round++) for (const m of f.text.matchAll(/\b(?:const|let|var)\s+(\w+)\s*=\s*([^;\n]+)/g)) if ([...named].some((v) => new RegExp(`(?<![.\\w])${v}\\b`).test(m[2]))) named.add(m[1]);
    const direct = '\\b(?:req|request)\\.(?:body|query|params)\\.(?:user\\w*|e?mail|name|login)\\b';
    const issued = [...f.text.matchAll(ISSUES)].some((m) => new RegExp([direct, ...[...named].map((v) => `(?<![.\\w])${v}\\b`)].join('|'), 'i').test(m[1] ?? m[2]));
    if (!issued) continue;
    const reached = f.text + [...f.text.matchAll(/\b(\w+)\(/g)].map((m) => byName.get(m[1])).filter((g) => g && g !== f && !/jwt|token/i.test(g.name)).map((g) => g!.text).join('\n');
    // A route with a middleware between path and handler may have asked already.
    const before = f.p.code.slice(Math.max(0, f.node.start! - 160), f.node.start!).split(f.name).pop() ?? '';
    if (CREDENTIAL.test(reached) || /\w/.test(before.replace(/\basync\b/, ''))) continue;
    report(f.p, 'BE-TOKEN-FOR-ANYONE', f.node, out);
  }
}

export function callerIdentity(files: Parsed[], out: RawDetection[]): void {
  const shipped = files.filter((p) => !isNotShipped(p.path));
  const functions = namedFunctions(shipped);
  plainCookieIdentity(shipped, out);
  if (shipped.some((p) => SIGNS_IN.test(p.code))) openSockets(shipped, functions, out);
  unconfirmedPasswordChange(shipped, functions, out);
  tokenForAnyone(functions, out);
}
