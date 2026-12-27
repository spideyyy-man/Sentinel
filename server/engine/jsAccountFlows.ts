/**
 * How an application recognises its users: checks that have to be awaited, tokens that have to be signed, events that have to
 * be proven, reset links that have to run out. Each rule needs two sides of the project to agree, so it looks at all files at once.
 */
import { getMemberName, getStringValue, nodeLine, nodeText, walkAst, type AstNode } from './astParser';
import { args, isFunction, keyName, report, type Parsed } from './jsSecurityRules';
import type { RawDetection } from './layer1ConfigSecrets';

interface Fn { p: Parsed; name: string; node: AstNode; text: string }

/** Comments removed with their lines kept: what a comment says about a check is not the check. */
export const uncommented = (code: string) => code.replace(/\/\*[\s\S]*?\*\/|(?<![:'"`\\\w/])\/\/[^\n]*/g, (c) => c.replace(/[^\n]/g, ''));

/** Every function with the name it is known by: its own, the variable or property it is held in, or the route it answers. */
export function namedFunctions(files: Parsed[]): Fn[] {
  const found: Fn[] = [];
  for (const p of files) {
    const held = new Map<AstNode, string>();
    walkAst(p.ast, (n) => {
      const id = (n.type === 'VariableDeclarator' ? n.id : n.type === 'AssignmentExpression' ? n.left : undefined) as AstNode | undefined;
      const value = (n.type === 'VariableDeclarator' ? n.init : n.right) as AstNode | undefined;
      if (id && value) for (const v of value.type === 'CallExpression' ? args(value) : [value]) if (isFunction(v)) held.set(v, getMemberName(id) ?? nodeText(p.code, id).split(/[:\s]/)[0]);
      if (n.type === 'CallExpression' && getStringValue(args(n)[0])?.startsWith('/')) for (const a of args(n).slice(1)) if (isFunction(a)) held.set(a, getStringValue(args(n)[0])!);
      if (/^(?:ObjectProperty|ClassProperty)$/.test(n.type) && isFunction(n.value as AstNode)) held.set(n.value as AstNode, keyName(n));
      if (!isFunction(n)) return;
      const own = n.type === 'ClassMethod' || n.type === 'ObjectMethod' ? keyName(n) : String((n.id as AstNode | undefined)?.name ?? '');
      const name = own || held.get(n);
      if (name) found.push({ p, name, node: n, text: uncommented(nodeText(p.code, n)) });
    });
  }
  return found;
}

const CHECK_NAME = /^(?:is|has|can|may|check|verify|validate|compare|match(?:es)?|authori[sz]e|authenticate|allow|owns?)(?=[A-Z_]|$)|(?:password|permission|access|token|signature)(?:Valid|Matches|Allowed|Ok)$/;

/** `isChanged()` or `checkAlive(url)` without await is a bug too, but it guards nothing. */
const GUARDS = /pass(?!ed|ive|age)|\bpin\b|Pin(?![a-z])|token|secret|signature|permission|access|auth|role|admin|owner|user|member|session|login|credential|allowed|\bcan[A-Z]|otp|code|key|captcha|licen[sc]e|quota|limit|^(?:has|validate|verify|authorize|compare|owns?)$/i;

/** `if (!verifyPassword(user, input)) throw ...` with an async check: a promise is always true, so nothing is ever refused. */
function unawaitedChecks(files: Parsed[], functions: Fn[], out: RawDetection[]): void {
  const declared = new Map<string, boolean>();
  for (const f of functions) {
    const returns = nodeText(f.p.code, f.node.returnType as AstNode);
    const promises = f.node.async === true || /^:\s*Promise</.test(returns);
    declared.set(f.name, (declared.get(f.name) ?? true) && promises);
  }
  for (const p of files) {
    const seen = new Set<AstNode>();
    const judge = (n: AstNode | null | undefined): void => {
      if (!n || seen.has(n)) return;
      if (n.type === 'LogicalExpression') { judge(n.left as AstNode); judge(n.right as AstNode); return; }
      if (n.type === 'ParenthesizedExpression') return judge(n.expression as AstNode);
      if (n.type === 'UnaryExpression' && n.operator === '!') return judge(n.argument as AstNode);
      if (n.type !== 'CallExpression') return;
      seen.add(n);
      const callee = n.callee as AstNode;
      const text = nodeText(p.code, callee);
      const name = getMemberName(callee) ?? text;
      const library = (/^argon2?\.verify$/.test(text) && /['"]argon2['"]/.test(p.code))
        || (/^bcrypt(?:js)?\.compare$/i.test(text) && args(n).length === 2)
        || (/^(?:jose\.)?jwtVerify$/.test(text) && /['"]jose['"]/.test(p.code));
      // `cache.has(id)` shares its short name with every Map, so only the class's own `this.has(id)` counts.
      const ours = declared.get(name) === true && CHECK_NAME.test(name) && GUARDS.test(name) && (callee.type === 'Identifier' || /[a-z][A-Z]/.test(name) || (callee.object as AstNode)?.type === 'ThisExpression');
      if (library || ours) report(p, 'BE-UNAWAITED-CHECK', n, out);
    };
    walkAst(p.ast, (n) => {
      if (n.type === 'IfStatement' || n.type === 'ConditionalExpression') judge(n.test as AstNode);
      if (n.type === 'UnaryExpression' && n.operator === '!') judge(n.argument as AstNode);
    });
  }
}

const PROVES = /\bverify\w*|\bhmac\b|createHmac|timingSafeEqual|signature|decipher|decrypt|\.subtle\b|\bunsign\b/i;
const NOT_IDENTITY = /cursor|csrf|xsrf|next_?page|page_?token|sync_?token|\bstate\b|unsubscribe|captcha/i;

/** `Buffer.from(JSON.stringify(user)).toString('base64')` handed out as a token and believed when it comes back. */
function unsignedTokens(files: Parsed[], functions: Fn[], out: RawDetection[]): void {
  const issuers = functions.filter((f) => /token|session/i.test(f.text) && !PROVES.test(f.text) && !NOT_IDENTITY.test(f.name)
    // `Basic ${btoa(clientId + ':' + clientSecret)}` is how the program itself signs in elsewhere.
    && !/\bbasic\b|client_?secret/i.test(f.text)
    && (/(?:token|session)/i.test(f.name) || /\b\w*(?:token|session)\w*\s*=\s*(?:Buffer|btoa)/i.test(f.text))
    && /(?:\bbtoa|Buffer\.from)\(\s*(?:JSON\.stringify\(|`[^`]*\$\{[^}]*(?:id|user|email|name)\b)[\s\S]{0,300}?(?:\.toString\(\s*['"]base64|\)$)|\bbtoa\(\s*JSON\.stringify\(/i.test(f.text)
    // It names somebody: `{ t: changedAt, e: epoch }` is a bookmark, not a login.
    && /(?:stringify\(\s*|\$\{|[{,]\s*)(?:\w+\.)?\w*(?:user|account|member|payload|session|claims|email|role|(?<![a-z])sub(?![a-z])|(?<![a-z])id(?![a-z])|[a-z]Id(?![a-z]))/.test(f.text));
  // `{ alg: 'none' }` in a header built by hand.
  for (const p of files) for (const m of p.code.matchAll(/JSON\.stringify\(\s*\{[^{}]*\balg['"]?\s*:\s*['"]none['"]/gi)) report(p, 'BE-UNSIGNED-TOKEN', p.ast, out, p.code.slice(0, m.index).split('\n').length);
  // `const ALG = process.env.JWT_ALG ?? 'none'; const header = { alg: ALG, typ: 'JWT' }`
  for (const p of files) for (const m of uncommented(p.code).matchAll(/\{[^{}]*\balg['"]?\s*:\s*(?:(['"])none\1|([A-Za-z_]\w*))[^{}]*\}/gi)) {
    if (!/\btyp['"]?\s*:/.test(m[0]) || out.some((d) => d.ruleId === 'BE-UNSIGNED-TOKEN' && d.file === p.path)) continue;
    if (m[2] && !new RegExp(`\\b${m[2]}\\s*(?::[^=\\n]+)?=\\s*(?:process\\.env\\.\\w+\\s*(?:\\?\\?|\\|\\|)\\s*)?['"]none['"]`, 'i').test(uncommented(p.code))) continue;
    report(p, 'BE-UNSIGNED-TOKEN', p.ast, out, uncommented(p.code).slice(0, m.index).split('\n').length);
  }
  if (!issuers.length) return;
  for (const f of functions) {
    if (!/token|session/i.test(f.text) || PROVES.test(f.text) || NOT_IDENTITY.test(f.name) || /\bbasic\b/i.test(f.text)) continue;
    const decodes = /Buffer\.from\(\s*[\w.$[\]!'"-]+(?:\([^()]*\))?\s*,\s*['"]base64(?:url)?['"]|\batob\(/.exec(f.text);
    if (!decodes || !/JSON\.parse\(|\.split\(\s*['"][:|]['"]/.test(f.text)) continue;
    // Only the innermost function that decodes.
    if (functions.some((g) => g !== f && g.p === f.p && g.node.start! > f.node.start! && g.node.end! <= f.node.end! && /base64|\batob\(/.test(g.text))) continue;
    // The signature is missing where the token is made.
    const maker = issuers.filter((g) => !issuers.some((x) => x !== g && x.p === g.p && x.node.start! > g.node.start! && x.node.end! <= g.node.end!))[0];
    report(maker.p, 'BE-UNSIGNED-TOKEN', maker.node, out, nodeLine(maker.node) + maker.text.slice(0, maker.text.search(/\bbtoa\(|Buffer\.from\(/)).split('\n').length - 1);
    return;
  }
}

const PAYMENT_EVENT = /(?:===?\s*|\bcase\s+)['"](?:checkout\.session\.|payment_intent\.|invoice\.p|charge\.|customer\.subscription\.|payment\.(?:captured|completed|succeeded|failed)|PAYMENT\.CAPTURE|order\.paid|subscription\.(?:created|activated|charged|updated))/;
const FROM_BODY = /\b(?:req|request|ctx\.request|c\.req)\.(?:body\b|json\(|text\()|@Body\(/;

/** A payment provider signs what it sends. A handler that never looks at the signature believes anybody. */
function unsignedWebhooks(files: Parsed[], functions: Fn[], out: RawDetection[]): void {
  if (files.some((p) => { const code = uncommented(p.code); return /constructEvent(?:Async)?\(|webhooks\.unwrap\(/.test(code) || (/webhook/i.test(code) && /createHmac|timingSafeEqual/.test(code)); })) return;
  for (const f of functions) {
    const event = PAYMENT_EVENT.exec(f.text);
    if (!event || !FROM_BODY.test(f.text)) continue;
    // A secret in a header or a check run before the handler also tells the sender.
    if (/\bverify\w*|\bvalidate\w*(?:signature|webhook)|headers?\b[^;\n]{0,40}(?:signature|secret|token|authorization)|\bretrieve\(/i.test(uncommented(f.p.code))) continue;
    report(f.p, 'BE-WEBHOOK-UNSIGNED', f.node, out, nodeLine(f.node) + f.text.slice(0, event.index).split('\n').length - 1);
  }
}

const RESET_NAME = /reset[\w/-]*pass|pass[\w/-]*reset|forgot[\w/-]*pass[\w/-]*(?:confirm|token)|recover[\w/-]*(?:pass|account)/i;
const SETS_PASSWORD = /\bpassword(?:_?hash)?\s*(?:=(?!=)|:(?!\s*(?:string|true|z\.|yup\.|Joi\.)))|\{[^{}]*\bpassword(?:Hash)?\s*\}|SET\s+password/i;
const FINDS_BY_TOKEN = /\b(?:where|find\w*|SELECT)\b[^;]{0,160}?\btoken\b|\b(?:where|find\w*|SELECT)\b[^;]{0,160}?\b\w*(?:reset|recovery)_?\w*token\b/i;
const EXPIRY = /expir|\bexp\b|\bttl\b|max_?age|valid_?until|created_?at|Date\.now|new Date|moment|dayjs|\bNOW\(/i;

/** The reset link: it has to run out, and using it has to end what a thief already opened. */
function passwordResets(files: Parsed[], functions: Fn[], out: RawDetection[]): void {
  const byName = new Map(functions.map((f) => [f.name, f]));
  /** The function with the project functions it calls, one level down. */
  const reach = (f: Fn) => f.text + [...f.text.matchAll(/\b(\w+)\(/g)].map((m) => byName.get(m[1])).filter((g) => g && g !== f && g.text.length < 4000).map((g) => g!.text).join('\n');
  const keepsSessions = files.some((p) => /\b(?:refresh_?tokens?|user_?sessions?|sessions?)\.(?:create|insert\w*|save)\(|INSERT\s+INTO\s+\W?(?:\w+_)?(?:refresh_tokens?|sessions?)\b/i.test(uncommented(p.code)));
  const reported = new Set<string>();
  for (const f of functions) {
    if (!RESET_NAME.test(f.name) || !SETS_PASSWORD.test(f.text)) continue;
    const reached = reach(f);
    const lookup = FINDS_BY_TOKEN.exec(f.text);
    if (!lookup || !/\.(?:update\w*|save|query|execute|run|set|findOneAndUpdate)\s*\(/.test(f.text)) continue;
    const at = (index: number) => nodeLine(f.node) + f.text.slice(0, index).split('\n').length - 1;
    // Signed tokens and caches carry the end of their life themselves.
    const elsewhere = /\bverify\w*\(|redis|\bcache\b|\bauth\.api\b/i.test(reached);
    // `'Token invalid or expired'` is only a message.
    if (!elsewhere && !EXPIRY.test(reached.replace(/(['"`])(?:(?!\1)[^\\\n]|\\.)*\1/g, (s) => (/\s\w+\s/.test(s) && !/\b(?:SELECT|WHERE)\b/i.test(s) ? '' : s)))) report(f.p, 'BE-RESET-TOKEN-NEVER-EXPIRES', f.node, out, at(lookup.index));
    if (!elsewhere && !/hash\w*[^\n]{0,30}token|token\w*[^\n]{0,30}hash|digest|\bsha\d|createHash/i.test(reached) && !reported.has(f.p.path)) {
      reported.add(f.p.path);
      report(f.p, 'BE-TOKEN-CLEARTEXT', f.node, out, at(lookup.index));
    }
    if (keepsSessions && !/session|refresh_?token|token_?version|password_?changed|revoke|sign_?out|log_?out|invalidate/i.test(reached)) {
      const set = [...f.text.matchAll(new RegExp(SETS_PASSWORD.source, 'gi'))].pop()!;
      report(f.p, 'BE-RESET-KEEPS-SESSIONS', f.node, out, at(set.index));
    }
  }
}

const RESET_CODE = /\b\w*(?:otp|one_?time_?(?:password|code|pin)|(?:reset|recovery|verification)_?(?:code|pin|otp))\b|\bpin\b/i;

/** A short code that is good for ever can be tried until it fits. */
function resetCodes(files: Parsed[], functions: Fn[], out: RawDetection[]): void {
  const about = new RegExp(`(?:reset|${RESET_CODE.source})[^\\n]{0,80}(?:expir|ttl|max_?age|created_?at|valid_?until)|(?:expir|ttl|valid_?until)\\w*[^\\n]{0,80}(?:reset|${RESET_CODE.source})`, 'i');
  // An end to the code's life written anywhere in the project, or left to a cache or the package that makes it.
  if (files.some((p) => { const code = uncommented(p.code); return about.test(code) || (/reset|otp/i.test(p.path) && EXPIRY.test(code)) || (/reset|otp/i.test(code) && /\bsetex\b|redis|\bspeakeasy\b|\botplib\b|better-auth/i.test(code)); })) return;
  for (const f of functions) {
    if (!RESET_NAME.test(f.name) || !SETS_PASSWORD.test(f.text) || FINDS_BY_TOKEN.test(f.text)) continue;
    const compared = new RegExp(`(?:${RESET_CODE.source})\\s*={2,3}(?!=)|={2,3}\\s*(?:\\w+\\??\\.)*(?:${RESET_CODE.source})|(?:is_?valid|verify|check|match|compare)_?(?:otp|code|pin)\\w*\\(`, 'i').exec(f.text);
    if (compared) report(f.p, 'BE-RESET-TOKEN-NEVER-EXPIRES', f.node, out, nodeLine(f.node) + f.text.slice(0, compared.index).split('\n').length - 1);
  }
}

/** A reset token made from nothing but what everybody knows, and one that is looked up without asking how old it is. */
function resetTokens(functions: Fn[], out: RawDetection[]): void {
  for (const f of functions) {
    if (!/reset/i.test(f.name + f.text) || !/token/i.test(f.name + f.text)) continue;
    // Only the innermost function around the statement.
    const inner = (index: number) => !functions.some((g) => g !== f && g.p === f.p && g.node.start! > f.node.start! && g.node.end! <= f.node.end! && f.node.start! + index >= g.node.start! && f.node.start! + index < g.node.end!);
    const line = (index: number) => nodeLine(f.node) + f.text.slice(0, index).split('\n').length - 1;
    for (const m of f.text.matchAll(/\b(\w*(?:token|code)\w*)\s*=\s*(?:\w+\s*\.\s*)?createHash\(\s*['"][\w-]+['"]\s*\)\s*\.update\(([^;]*?)\)\s*\.digest\(/gi)) {
      // A digest of the token itself is how it should be stored; a secret or a random part cannot be guessed.
      if (!/e-?mail|user|\bid\b|Date\.now/i.test(m[2]) || /token|code|random|nonce|uuid|salt|secret|process\.env/i.test(m[2]) || !inner(m.index)) continue;
      report(f.p, 'BE-INSECURE-RANDOM', f.node, out, line(m.index));
    }
    const lookup = /\bSELECT\b[^;]{0,120}\bFROM\s+\W?\w*reset\w*[^;]{0,60}\bWHERE\s+\W?token\b/i.exec(f.text);
    if (!lookup || !inner(lookup.index)) continue;
    const around = [f, ...functions.filter((g) => g !== f && new RegExp(`\\b${f.name.replace(/\W/g, '\\$&')}\\(`).test(g.text))].map((g) => g.text.replace(/ORDER\s+BY\s+\w+/gi, '')).join('\n');
    const age = EXPIRY.test(around.replace(/(['"`])(?:(?!\1)[^\\\n]|\\.)*\1/g, (s) => (/\bSELECT\b/i.test(s) ? s : '')));
    if (!age && !out.some((d) => d.ruleId === 'BE-RESET-TOKEN-NEVER-EXPIRES' && d.file === f.p.path && Math.abs(d.line! - line(lookup.index)) < 3)) report(f.p, 'BE-RESET-TOKEN-NEVER-EXPIRES', f.node, out, line(lookup.index));
  }
}

const LOGIN_HEADER = /\breq(?:uest)?\.(?:headers(?:\.authorization\b|\[\s*['"](?:authorization|x-(?:api-key|access-token|auth-token))['"]\s*\])|(?:get|header)\(\s*['"](?:authorization|x-(?:api-key|access-token|auth-token))['"]\s*\))/gi;
/** `if (!req.headers.authorization) return res.sendStatus(401); next();` */
function headerPresence(functions: Fn[], out: RawDetection[]): void {
  for (const f of functions) {
    const first = f.text.search(LOGIN_HEADER);
    if (first < 0 || !/\bnext\(\s*\)/.test(f.text) || !/\b40[13]\b|unauthori[sz]ed|forbidden/i.test(f.text)) continue;
    const held = [...f.text.matchAll(/\b(?:const|let|var)\s+(\w+)\s*=\s*([^;\n]+)/g)].filter((m) => m[2].search(LOGIN_HEADER) === 0 && m[2].replace(LOGIN_HEADER, '').trim() === '').map((m) => m[1]);
    // What is left once the question "is it there" is taken out may look at the value, or hand the request on.
    const rest = f.text.replace(LOGIN_HEADER, '@').replace(new RegExp(`\\b(?:const|let|var)\\s+(?:${held.join('|') || '-'})\\s*=\\s*@`, 'g'), '');
    const asked = rest.replace(new RegExp(`\\bif\\s*\\(\\s*!?\\s*(?:@|${held.join('|') || '-'})\\s*\\)`, 'g'), '');
    if (asked === rest || /@/.test(asked) || held.some((h) => new RegExp(`\\b${h}\\b`).test(asked)) || /\((?:[^()]*,\s*)?req(?:uest)?\s*[,)](?!\s*(?:=>|\{|:))|\breq(?:uest)?\.(?:session|user|cookies|headers|get)\b/.test(asked.replace(/^[^{]*\{/, ''))) continue;
    report(f.p, 'BE-HEADER-PRESENCE-AUTH', f.node, out, nodeLine(f.node) + f.text.slice(0, first).split('\n').length - 1);
  }
}

const PRIVATE_KEY = /^(?:password|passwd|pwd|ssn|apiKey|api_key|cvv|pin)$/;
const SERVER_KEY = /(?:SECRET|PRIVATE_KEY|ACCESS_KEY|PASSWORD|DATABASE_URL|STRIPE_KEY)/;
const plain = (n: AstNode | undefined | null): AstNode | undefined => (n && /^TS(?:As|Satisfies|NonNull)Expression$/.test(n.type) ? plain(n.expression as AstNode) : n ?? undefined);
const literalKeys = (n: AstNode | undefined) => (n?.type === 'ObjectExpression' ? (n.properties as AstNode[]).filter((x) => x.type === 'ObjectProperty' && (x.value as AstNode).type === 'StringLiteral') : []);

/** `export const users = [{ name: 'admin', password: 'admin123' }]`: accounts, or the server's own secrets, kept in the source and sent out whole. */
function literalStores(files: Parsed[], out: RawDetection[]): void {
  const stores: { p: Parsed; name: string; people: boolean; line: number }[] = [];
  for (const p of files) {
    if (/(?:^|\/)(?:__)?(?:tests?|mocks?|fixtures?|stories)(?:__)?\/|\.(?:test|spec|stories)\./i.test(p.file.path)) continue;
    for (const s of (((p.ast.type === 'File' ? p.ast.program : p.ast) as AstNode).body as AstNode[]) ?? []) {
      const d = (s.type === 'ExportNamedDeclaration' ? s.declaration : s) as AstNode | undefined;
      if (d?.type !== 'VariableDeclaration') continue;
      for (const v of d.declarations as AstNode[]) {
        const value = plain(v.init as AstNode);
        const rows = value?.type === 'ArrayExpression' ? (value.elements as AstNode[]) : [];
        const secret = rows.flatMap((r) => literalKeys(r ?? undefined)).find((x) => PRIVATE_KEY.test(keyName(x)));
        const name = String((v.id as AstNode).name ?? '');
        if (secret && literalKeys(rows[0]).some((x) => /user|name|e?mail|login/i.test(keyName(x)))) stores.push({ p, name, people: true, line: nodeLine(secret) });
        else if (literalKeys(value).some((x) => SERVER_KEY.test(keyName(x)))) stores.push({ p, name, people: false, line: nodeLine(v) });
      }
    }
  }
  for (const store of stores) {
    let compared = false;
    for (const p of files) {
      if (p !== store.p && !new RegExp(`\\bimport\\b[^;]*\\b${store.name}\\b[^;]*\\bfrom\\b|\\{[^{}]*\\b${store.name}\\b[^{}]*\\}\\s*=\\s*require\\(`).test(p.code)) continue;
      compared ||= /\.(?:password|passwd|pwd)\s*={2,3}(?!=)|={2,3}\s*\w+\.(?:password|passwd|pwd)\b/.test(p.code);
      const taken = new RegExp(`\\b(?:const|let|var)\\s+(\\w+)\\s*=\\s*${store.name}(?:\\.(?:find|filter|at|slice)\\(|\\[|\\s*;)`, 'g');
      const names = new Set([store.name, ...[...p.code.matchAll(taken)].map((m) => m[1])]);
      walkAst(p.ast, (n) => {
        if (n.type !== 'CallExpression' || !/^(?:(?:res|reply|response|ctx|c)(?:\.status\([^()]*\))?\.(?:json|send)|(?:Next)?Response\.json)$/.test(nodeText(p.code, n.callee as AstNode))) return;
        const sent = args(n)[0];
        const values = sent?.type === 'ObjectExpression' ? (sent.properties as AstNode[]).map((x) => (x.type === 'SpreadElement' ? x.argument : x.value) as AstNode) : [sent];
        if (values.some((v) => v?.type === 'Identifier' && names.has(String(v.name)))) report(p, store.people ? 'BE-USER-RECORD-EXPOSURE' : 'BE-ENV-EXPOSURE', n, out);
      });
    }
    if (store.people && compared) report(store.p, 'BE-CLEARTEXT-PASSWORD', store.p.ast, out, store.line);
  }
}

/** A Next.js page that looks up the person named in its address and shows what only that person should see. */
function openProfilePages(files: Parsed[], out: RawDetection[]): void {
  for (const p of files) {
    if (!/(?:^|\/)(?:app\/(?:.*\/)?\[\w+\]\/page|pages\/(?!api\/).*\[\w+\])\.[jt]sx?$/.test(p.file.path) || /['"]use client['"]/.test(p.code)) continue;
    const code = uncommented(p.code);
    if (/session|cookies\(|headers\(|currentUser|\bauth\w*\(|getServerSession|redirect\(|(?:require|verify|check)\w*\(/i.test(code)) continue;
    for (const m of code.matchAll(/\b(?:const|let)\s+(\w+)\s*=\s*(?:await\s+)?[\w.]*(?:users?|customers?|accounts?|patients?|employees?|members?)\.find\w*\([^;]*?\b(?:params|id)\b/gi)) {
      if (new RegExp(`\\{\\s*${m[1]}\\??\\.(?:ssn|apiKey|api_key|password\\w*|iban|salary|dateOfBirth|phone\\w*)\\s*\\}`).test(code)) report(p, 'BE-OPEN-PROFILE-PAGE', p.ast, out, code.slice(0, m.index).split('\n').length);
    }
  }
}

/** API keys are shown once and looked up by what the client sends: a digest is enough, the key itself is a password list. */
function storedApiKeys(functions: Fn[], out: RawDetection[]): void {
  for (const f of functions) {
    const stored = /INSERT\s+INTO\s+\W?\w*(?:api_?keys?|access_tokens?|personal_tokens?)\W?\s*\([^)]*(?<![\w])(?:key|token|api_?key|key_value|secret)\b(?!_)[^)]*\)|\b(?:api_?keys?|personalAccessTokens?|accessTokens?)\.(?:create|insert\w*)\(\s*\{(?:\s*data\s*:\s*\{)?[^{}]*(?<![\w.])(?:key|token|apiKey|secret)\s*[:,}]/i.exec(f.text);
    if (!stored || /hash|digest|hmac|encrypt|cipher|\bsha\d/i.test(f.text)) continue;
    if (functions.some((g) => g !== f && g.p === f.p && g.node.start! > f.node.start! && g.node.end! <= f.node.end! && g.text.includes(stored[0]))) continue;
    report(f.p, 'BE-TOKEN-CLEARTEXT', f.node, out, nodeLine(f.node) + f.text.slice(0, stored.index).split('\n').length - 1);
  }
}

/** `new SignJWT({ sub }).setIssuedAt().sign(key)` without `.setExpirationTime()`. */
function endlessJoseTokens(p: Parsed, out: RawDetection[]): void {
  if (!/new SignJWT\(/.test(p.code)) return;
  walkAst(p.ast, (n) => {
    if (n.type !== 'CallExpression' || getMemberName(n.callee as AstNode) !== 'sign') return;
    const chain = nodeText(p.code, (n.callee as AstNode).object as AstNode);
    if (/^new SignJWT\(/.test(chain) && !/setExpirationTime|\bexp\b|\.\.\./.test(chain)
      // Claims put together elsewhere in the file may carry the end themselves.
      && (/^new SignJWT\(\s*\{/.test(chain) || !/\bexp\s*[,:=]/.test(p.code))) report(p, 'BE-JWT-NO-EXPIRY', n, out);
  });
}

export function accountFlows(files: Parsed[], out: RawDetection[]): void {
  const functions = namedFunctions(files);
  unawaitedChecks(files, functions, out);
  unsignedTokens(files, functions, out);
  unsignedWebhooks(files, functions, out);
  passwordResets(files, functions, out);
  resetCodes(files, functions, out);
  resetTokens(functions, out);
  literalStores(files, out);
  openProfilePages(files, out);
  headerPresence(functions, out);
  storedApiKeys(functions, out);
  for (const p of files) endlessJoseTokens(p, out);
}
