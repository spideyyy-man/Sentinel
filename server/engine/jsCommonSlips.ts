/**
 * Mistakes that look the same in every project: CORS written by hand, keys that fall back to a published value, private
 * files in a public folder, tokens from a shared Math.random() helper, and whole user records inside a token.
 */
import { getMemberName, nodeLine, nodeText, walkAst, type AstNode } from './astParser';
import { uncommented } from './jsAccountFlows';
import { args, isFunction, keyName, report, type Parsed } from './jsSecurityRules';
import type { RawDetection } from './layer1ConfigSecrets';
import type { IngestedFile } from '../../shared/types';

const escaped = (name: string) => name.replace(/\$/g, '\\$');
const within = (outer: AstNode, inner: AstNode) => outer.start! <= inner.start! && outer.end! >= inner.end!;

const ORIGIN_READ = /\bheaders?(?:\??\.origin\b|(?:\?\.)?\[\s*['"]origin['"]\s*\]|\(\s*['"]origin['"]\s*\)|(?:\(\))?\??\.get\(\s*['"]origin['"]\s*\))|\breq(?:uest)?\.get\(\s*['"]origin['"]\s*\)/i;
const SENDS_COOKIES = /Access-Control-Allow-Credentials['"]\s*[,:]\s*(?:['"]true['"]|true)|\bcredentials\s*:\s*true\b/i;

/** Names in one function that hold the Origin header, or something worked out from it. */
function originNames(code: string, fn: AstNode): { origin: Set<string>; derived: Set<string> } {
  const origin = new Set(((fn.params as AstNode[]) ?? []).map((x) => String(x.name ?? '')).filter((n) => /^(?:request_?)?origin$/i.test(n)));
  walkAst(fn, (n) => { if (n.type === 'VariableDeclarator' && n.init && ORIGIN_READ.test(nodeText(code, n.init as AstNode)) && !/\w\(.*ORIGIN|includes|find\(/.test(nodeText(code, n.init as AstNode))) origin.add(String((n.id as AstNode).name)); });
  const derived = new Set<string>();
  walkAst(fn, (n) => { if (n.type === 'VariableDeclarator' && n.init && !origin.has(String((n.id as AstNode).name)) && mentions(nodeText(code, n.init as AstNode), origin)) derived.add(String((n.id as AstNode).name)); });
  return { origin, derived };
}
const mentions = (text: string, names: ReadonlySet<string>) => ORIGIN_READ.test(text) || [...names].some((n) => new RegExp(`(?<![\\w.$])${escaped(n)}(?![\\w$])`).test(text));

/** `res.setHeader('Access-Control-Allow-Origin', req.headers.origin)` next to `Allow-Credentials: true`, and nothing asks which origin it is. */
function reflectedOrigin(p: Parsed, out: RawDetection[]): void {
  if (!/Access-Control-Allow-Origin/i.test(p.code)) return;
  const functions: AstNode[] = [];
  walkAst(p.ast, (n) => { if (isFunction(n)) functions.push(n); });
  const done = new Set<AstNode>();
  walkAst(p.ast, (n) => {
    const value = n.type === 'CallExpression' && /^['"]Access-Control-Allow-Origin['"]$/i.test(nodeText(p.code, args(n)[0])) ? args(n)[1]
      : n.type === 'ObjectProperty' && /^access-control-allow-origin$/i.test(keyName(n)) ? n.value as AstNode : undefined;
    const fn = value && functions.filter((f) => within(f, n)).pop();
    if (!value || !fn || done.has(fn) || !SENDS_COOKIES.test(nodeText(p.code, fn))) return;
    const { origin, derived } = originNames(p.code, fn);
    // `origin || '*'` still answers with whatever came in.
    const sent = nodeText(p.code, value).replace(/\s*(?:\|\||\?\?)\s*['"][^'"]*['"]$/, '');
    // `corsHeaders(origin)` is given its origin by a caller, who may have checked it.
    if (((fn.params as AstNode[]) ?? []).some((x) => x.name === sent)) return;
    if (!origin.has(sent) && !(ORIGIN_READ.test(sent) && !/[?(].*:|includes|find\(/.test(sent.replace(ORIGIN_READ, '')))) return;
    const names = new Set([...origin, ...derived]);
    const asks = (test: AstNode) => mentions(nodeText(p.code, test).replace(new RegExp(`(?:^|(?<=(?:(?<!\\w)\\(|[&|])\\s*))!?\\s*(?:${[...origin].map(escaped).join('|') || '-'})(?=\\s*(?:$|[)&|]))`, 'g'), ''), names);
    let checked = false;
    walkAst(fn, (x) => {
      if ((x.type === 'IfStatement' || x.type === 'ConditionalExpression' || x.type === 'LogicalExpression') && asks((x.test ?? x.left) as AstNode) &&
        (within(x, n) || (x.type === 'IfStatement' && x.end! < n.start! && /\breturn\b|\bthrow\b/.test(nodeText(p.code, x.consequent as AstNode))))) checked = true;
    });
    if (checked) return;
    done.add(fn);
    report(p, 'BE-CORS-ANY-ORIGIN', n, out);
  });
}

/** The same through a package: `origin: (origin, cb) => cb(null, true)`, `app.enableCors({ origin: true, credentials: true })`. */
function openCorsOptions(p: Parsed, out: RawDetection[]): void {
  if (!/cors/i.test(p.code)) return;
  walkAst(p.ast, (n) => {
    if (n.type !== 'ObjectExpression') return;
    const fields = ((n.properties as AstNode[]) ?? []);
    const origin = fields.find((x) => /^Object(?:Property|Method)$/.test(x.type) && keyName(x) === 'origin');
    if (!origin || !fields.some((x) => /^credentials\s*:\s*true$/.test(nodeText(p.code, x)))) return;
    const value = (origin.type === 'ObjectMethod' ? origin : origin.value) as AstNode;
    if (isFunction(value)) {
      const [first, second] = ((value.params as AstNode[]) ?? []).map((x) => String(x.name ?? ''));
      const body = uncommented(nodeText(p.code, value.body as AstNode));
      if (second && new RegExp(`\\b${escaped(second)}\\(\\s*null\\s*,\\s*(?:true|${escaped(first)})\\s*\\)`).test(body) && !/\bif\b|\?|&&|\|\||Error|false/.test(body)) report(p, 'BE-CORS-ANY-ORIGIN', origin, out);
    } else if (/^true$/.test(nodeText(p.code, value)) && new RegExp(`(?:enableCors\\(|register\\(\\s*\\w*[cC]ors\\w*\\s*,)\\s*$`).test(p.code.slice(Math.max(0, n.start! - 80), n.start!))) report(p, 'BE-CORS-ANY-ORIGIN', origin, out);
  });
}

const HOST = /^(?:https?:\/\/)?(?:[\w-]+\.)+[a-z]{2,}$|^https?:\/\/localhost$/i;

/** A pattern for a host that other hosts fit as well: no end, a dot that means any character, or a start in the middle of a name. */
function looseHostPattern(source: string): boolean {
  if (!/[a-z0-9]\\?\.[a-z]{2,}/i.test(source)) return false;
  return !/\$\)?$/.test(source) || /[a-z0-9](?<!\\)\.[a-z]{2,}/i.test(source.replace(/\\\./g, '\\')) || (!/^\(?\^/.test(source) && !/^(?:\(\?:)?(?:\\\.|:?\\\/\\\/|\/\/)/.test(source));
}

/** `origin.includes('example.com')`: `example.com.evil.net` passes too. */
function weakOriginChecks(p: Parsed, out: RawDetection[]): void {
  if (!/origin/i.test(p.code)) return;
  const texts = new Map<string, string>();
  const lists = new Set<string>();
  const patterns = new Map<string, string>();
  walkAst(p.ast, (n) => {
    const init = n.type === 'VariableDeclarator' ? n.init as AstNode | undefined : undefined;
    const name = String((n.id as AstNode | undefined)?.name ?? '');
    if (init?.type === 'StringLiteral') texts.set(name, String(init.value));
    if (init?.type === 'RegExpLiteral') patterns.set(name, String(init.pattern));
    if (init?.type === 'ArrayExpression' && (init.elements as AstNode[]).some((e) => e?.type === 'StringLiteral' && e.value === 'null')) lists.add(name);
  });
  const seen = new Set<number>();
  walkAst(p.ast, (fn) => {
    if (!isFunction(fn)) return;
    const { origin } = originNames(p.code, fn);
    if (!origin.size) return;
    // `function allowed(origin) { return origin; }`
    const steps = ((fn.body as AstNode).body as AstNode[] | undefined) ?? [];
    const last = steps[steps.length - 1];
    if (last?.type === 'ReturnStatement' && origin.has(nodeText(p.code, last.argument as AstNode)) && steps.slice(0, -1).every((s) => s.type === 'IfStatement' && [...origin].some((o) => nodeText(p.code, s.test as AstNode) === `!${o}`))) report(p, 'BE-CORS-ANY-ORIGIN', last, out);
    const isOrigin = (n: AstNode | undefined) => !!n && [...origin].some((o) => new RegExp(`^${escaped(o)}(?:\\??\\.toLowerCase\\(\\))?$`).test(nodeText(p.code, n)));
    walkAst(fn.body, (n) => {
      if (n.type !== 'CallExpression' && n.type !== 'OptionalCallExpression') return;
      const callee = n.callee as AstNode;
      const [method, on, first] = [getMemberName(callee), callee.object as AstNode | undefined, args(n)[0]];
      if (!method || !on || !first || seen.has(n.start!)) return;
      const text = first.type === 'StringLiteral' ? String(first.value) : first.type === 'Identifier' ? texts.get(String(first.name)) ?? '' : '';
      const pattern = (x: AstNode) => (x.type === 'RegExpLiteral' ? String(x.pattern) : x.type === 'Identifier' ? patterns.get(String(x.name)) : undefined);
      const both = new RegExp(`\\.endsWith\\(\\s*['"\`]\\.`).test(p.code.slice(Math.max(0, n.start! - 160), n.end! + 160));
      const weak = isOrigin(on)
        ? (/^(?:includes|indexOf)$/.test(method) && HOST.test(text)) || (method === 'startsWith' && !both && /^https?:\/\//.test(text) && HOST.test(text)) ||
          (method === 'endsWith' && HOST.test(text) && !/^https?:/.test(text)) || (method === 'match' && looseHostPattern(pattern(first) ?? ''))
        : isOrigin(first) && ((method === 'test' && looseHostPattern(pattern(on) ?? '')) || (method === 'includes' && on.type === 'Identifier' && lists.has(String(on.name))));
      if (!weak) return;
      seen.add(n.start!);
      report(p, 'BE-CORS-WEAK-ORIGIN-CHECK', n, out);
    });
  });
}

/** `ACCESS_TOKEN_SECRET: Joi.string().default('ChangeMe!')`: whoever forgets the variable signs with a value everybody can read. */
function defaultedKeys(p: Parsed, out: RawDetection[]): void {
  if (!/\bdefault\b/.test(p.code) || !/\b(?:joi|zod|yup|envalid|cleanEnv|convict|valibot|createEnv)\b/i.test(p.code)) return;
  walkAst(p.ast, (n) => {
    if (n.type !== 'ObjectProperty' || !/(?:SECRET|PRIVATE_?(?:\w+_)?KEY|(?:ENCRYPTION|SIGNING|JWT|SESSION|COOKIE)_?KEY)$/i.test(keyName(n))) return;
    const text = nodeText(p.code, n.value as AstNode);
    const given = /\.default\(\s*(['"`])([^'"`$]{3,})\1\s*,?\s*\)|\bdefault\s*:\s*(['"`])([^'"`$]{3,})\3/.exec(text);
    if (given && text.length < 400) report(p, 'BE-SECRET-DEFAULT', n, out, nodeLine(n) + text.slice(0, given.index).split('\n').length - 1);
  });
}

const DATA_FILE = /\.(?:db|sqlite3?|sql|dump|bak)['"`]/i;

/** The settings file sent on request, or the database kept or copied where the static folder serves it. */
function servedPrivateFiles(files: Parsed[], out: RawDetection[]): void {
  const served = new Set<string>();
  for (const p of files) for (const m of uncommented(p.code).matchAll(/\b(?:express\.static|serveStatic|koaStatic)\(\s*(?:path\.)?(?:join|resolve)?\(?[^'"`)\n]*['"`]\.?\/?([\w-]+)\/?['"`]/g)) served.add(m[1]);
  for (const p of files) walkAst(p.ast, (n) => {
    if (n.type !== 'CallExpression') return;
    const callee = nodeText(p.code, n.callee as AstNode);
    const text = nodeText(p.code, n);
    if (/^(?:res|reply|response)(?:\.\w+\([^)]*\))*\.(?:sendFile|download)$/.test(callee)) {
      if (/(?:^|[/'"`])\.env['"`]/.test(nodeText(p.code, args(n)[0]))) report(p, 'BE-PRIVATE-FILE-SERVED', n, out);
    } else if (/^(?:path\.)?(?:join|resolve)$/.test(callee) && DATA_FILE.test(text) && args(n).some((a) => a.type === 'StringLiteral' && String(a.value).split('/').some((part) => served.has(part)))) report(p, 'BE-PRIVATE-FILE-SERVED', n, out);
  });
}

const PREDICTABLE = /\bMath\.random\(\)/;

/** `user.resetToken = utils.randomString(16)`, and randomString is a loop over Math.random() somewhere else. */
function sharedRandomHelpers(files: Parsed[], out: RawDetection[]): void {
  for (const p of files) {
    if (!PREDICTABLE.test(p.code)) continue;
    walkAst(p.ast, (n) => {
      const fn = (n.type === 'FunctionDeclaration' || n.type === 'ObjectMethod' || n.type === 'ClassMethod' ? n : n.type === 'VariableDeclarator' ? n.init : n.type === 'ObjectProperty' ? n.value : undefined) as AstNode | undefined;
      const name = String(((n.id ?? n.key) as AstNode | undefined)?.name ?? '');
      if (!fn || !isFunction(fn) || !/^[A-Za-z_$][\w$]{3,}$/.test(name) || fn.end! - fn.start! > 900 || !PREDICTABLE.test(nodeText(p.code, fn))) return;
      // A function named after the secret it makes is reported where it is written.
      if (/token|secret|otp|passw|session|api_?key/i.test(name)) return;
      const use = new RegExp(`(?:token|secret|otp|passcode|password|session_?id|api_?key|(?:reset|verification|recovery|invite)_?code)['"\\]]*\\s*[:=]\\s*(?:await\\s+)?(?:\\w+\\.)*${escaped(name)}\\(`, 'i');
      if (!files.some((f) => use.test(uncommented(f.code)))) return;
      report(p, 'BE-INSECURE-RANDOM', n, out, nodeLine(fn) + nodeText(p.code, fn).split('\n').findIndex((l) => PREDICTABLE.test(l)));
    });
  }
}

/** `jwt.sign(user.toJSON(), key)`: anybody who holds the token can read the password hash in it. */
function recordsInTokens(files: Parsed[], out: RawDetection[]): void {
  const passport = files.some((p) => /\bdone\(\s*null\s*,\s*\w*[uU]ser(?:\.(?:toJSON|toObject)\(\))?\s*\)/.test(p.code));
  for (const p of files) walkAst(p.ast, (n) => {
    if (n.type !== 'CallExpression' || !/^(?:jwt|jsonwebtoken)\.sign$/i.test(nodeText(p.code, n.callee as AstNode))) return;
    const first = args(n)[0];
    const inner = first?.type === 'ObjectExpression' && (first.properties as AstNode[])?.every((x) => x.type === 'SpreadElement') ? (first.properties as AstNode[])[0]?.argument as AstNode : first;
    const text = nodeText(p.code, inner);
    if (/^(?:\w+\.)*\w*(?:user|account|member|customer)\.(?:toJSON|toObject)\(\)$/i.test(text) || (passport && text === 'req.user')) report(p, 'BE-USER-RECORD-EXPOSURE', n, out);
  });
}

/** `morgan.token('body', (req) => JSON.stringify(req.body))` in a project that signs people in with a password. */
function requestBodiesInAccessLog(files: Parsed[], out: RawDetection[]): void {
  if (!files.some((p) => /\breq\.body\b[^;\n]*\bpassw|\{[^}]*\bpassw\w*[^}]*\}\s*=\s*req\.body|passwordField/i.test(p.code))) return;
  for (const p of files) walkAst(p.ast, (n) => {
    if (n.type !== 'CallExpression' || nodeText(p.code, n.callee as AstNode) !== 'morgan.token') return;
    const shown = /JSON\.stringify\(\s*req\.(?:body|headers)\s*[,)]|\breturn\s+req\.body\s*;/.exec(nodeText(p.code, args(n)[1]));
    if (shown && !/redact|mask|delete\s|authorization|omit\(/i.test(nodeText(p.code, args(n)[1]))) report(p, 'BE-SENSITIVE-LOG', n, out);
  });
}

/** Accounts, groups and network cards of the server in the answer of a route nobody has to sign in for. */
function hostDetails(p: Parsed, out: RawDetection[]): void {
  const code = uncommented(p.code);
  if (!/\bos\.(?:networkInterfaces|userInfo)\(\)/.test(code) || !/\bres(?:ponse)?\.(?:json|send)\(|Response\.json\(/.test(code)) return;
  if (/auth|session|require_?(?:user|login|admin)|is_?admin|token|\bguard/i.test(code)) return;
  walkAst(p.ast, (n) => {
    if (n.type === 'ObjectExpression' && (nodeText(p.code, n).match(/\bos\.\w+\(\)/g) ?? []).length >= 4 && !((n.properties as AstNode[]) ?? []).some((x) => (x.value as AstNode | undefined)?.type === 'ObjectExpression' && (nodeText(p.code, x).match(/\bos\.\w+\(\)/g) ?? []).length >= 4)) report(p, 'BE-HOST-DETAILS', n, out);
  });
}

/** `?returnTo=javascript:…` shown as `<a href="{{returnTo}}">`: escaping the quotes does not make an address safe. */
function linksFromQuery(files: Parsed[], all: IngestedFile[], out: RawDetection[]): void {
  const links = new Set<string>();
  for (const f of all) if (/\.(?:hbs|handlebars|ejs|njk|mustache|liquid)$/i.test(f.path)) for (const m of f.content.matchAll(/\bhref\s*=\s*["'](?:\{\{\s*([\w.]+)\s*\}\}|<%=\s*([\w.]+)\s*%>)/g)) links.add((m[1] ?? m[2]).split('.').pop()!);
  if (!links.size) return;
  for (const p of files) walkAst(p.ast, (fn) => {
    if (!isFunction(fn)) return;
    const code = nodeText(p.code, fn);
    if (!/@Render\(|\.render\(/.test(p.code)) return;
    const asked = new Set([...code.matchAll(/@Query\(\s*['"](\w+)['"]\s*\)\s*(\w+)/g)].map((m) => m[2]));
    walkAst(fn.body, (n) => {
      if (isFunction(n)) return false;
      if (n.type !== 'ObjectProperty' || !links.has(keyName(n))) return;
      const value = nodeText(p.code, n.value as AstNode).replace(/\s*(?:\|\||\?\?)\s*(?:['"][^'"]*['"]|null|undefined)$/, '');
      if (!asked.has(value) && !/^req(?:uest)?\.query\.\w+$/.test(value)) return;
      if (new RegExp(`${escaped(value)}\\??\\.(?:startsWith|match)\\(|(?:test|valid\\w*|safe\\w*|is[A-Z]\\w*)\\(\\s*${escaped(value)}\\b|new URL\\(`).test(code)) return;
      report(p, 'FE-LINK-FROM-QUERY', n, out);
    });
  });
}

/** `User.findByEmail(req.body.email)` around `findOne({ email })`: `{ "$gt": "" }` finds somebody without an address. */
function requestObjectsInFinders(files: Parsed[], out: RawDetection[]): void {
  const all = files.map((p) => uncommented(p.code));
  if (!all.some((c) => /\bmongoose\b/.test(c)) || all.some((c) => /mongo-?sanitize|sanitizeFilter|express-validator|celebrate|class-validator|\b(?:joi|zod|yup|ajv|openapi)\b/i.test(c))) return;
  const finders = new Set<string>();
  for (const c of all) for (const m of c.matchAll(/(?:\.statics\.(\w+)\s*=\s*(?:async\s+)?(?:function\s*\w*\s*)?|\bstatic\s+(?:async\s+)?(\w+)\s*)\(\s*(\w+)\s*\)\s*(?:=>\s*)?\{([\s\S]{0,250})/g)) {
    if (new RegExp(`\\bfind(?:One)?\\(\\s*\\{\\s*(?:['"]?[\\w.]+['"]?\\s*:\\s*)?${m[3]}\\s*[,}]`).test(m[4]) && !new RegExp(`String\\(|typeof\\s+${m[3]}|${m[3]}\\.\\w+\\(`).test(m[4])) finders.add(m[1] ?? m[2]);
  }
  if (finders.size) for (const p of files) walkAst(p.ast, (n) => {
    if (n.type === 'CallExpression' && finders.has(getMemberName(n.callee as AstNode) ?? '') && /^req(?:uest)?\.(?:body|query)\.\w+$/.test(nodeText(p.code, args(n)[0]))) report(p, 'BE-NOSQL-OBJECT-INPUT', n, out);
  });
}

export function commonSlips(files: Parsed[], all: IngestedFile[], hidesPassword: boolean, out: RawDetection[]): void {
  const cookies = files.some((p) => SENDS_COOKIES.test(uncommented(p.code)));
  for (const p of files) {
    reflectedOrigin(p, out);
    openCorsOptions(p, out);
    if (cookies) weakOriginChecks(p, out);
    defaultedKeys(p, out);
    hostDetails(p, out);
  }
  servedPrivateFiles(files, out);
  sharedRandomHelpers(files, out);
  if (!hidesPassword) recordsInTokens(files, out);
  requestBodiesInAccessLog(files, out);
  requestObjectsInFinders(files, out);
  linksFromQuery(files, all, out);
}
