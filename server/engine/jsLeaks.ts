/**
 * Secrets and account data that leave through doors other than `res.json`: replies of AI tools, helpers that log or answer
 * for a handler, GraphQL types, cookies and mail templates.
 */
import { getMemberName, getStringValue, nodeLine, nodeText, walkAst, type AstNode } from './astParser';
import { namedFunctions, uncommented } from './jsAccountFlows';
import { args, isFunction, keyName, report, type Parsed } from './jsSecurityRules';
import type { RawDetection } from './layer1ConfigSecrets';
import type { IngestedFile } from '../../shared/types';

const list = (value: unknown) => ((value as (AstNode | null)[] | undefined) ?? []).filter((x): x is AstNode => !!x);
const nameOf = (n: AstNode | null | undefined): string => (n?.type === 'Identifier' ? String(n.name) : n?.type === 'AssignmentPattern' ? nameOf(n.left as AstNode) : n?.type === 'RestElement' ? nameOf(n.argument as AstNode) : '');
const SECRET_ENV = /^process\.env\.\w*(?:SECRET|PASSWORD|PRIVATE_KEY|API_KEY|TOKEN|DATABASE_URL|SECRET_KEY)$/;
const LOG = /^(?:(?:this\.)?(?:console|logger|log|winston|pino|bunyan|_logger)|fastify\.log|req\.log)\.(?:log|info|warn|warning|error|debug|trace|fatal|verbose)$/;

/** Parameters, by position, that a project function hands on: to a log line, or into the body of the response. */
export type Passes = ReadonlyMap<string, ReadonlySet<number>>;

/** Names a value is printed under: itself, inside a template or a concatenation, or serialised. */
function shownNames(code: string, n: AstNode, out: string[] = []): string[] {
  if (n.type === 'Identifier') out.push(String(n.name));
  else if (n.type === 'TemplateLiteral') list(n.expressions).forEach((e) => shownNames(code, e, out));
  else if (n.type === 'BinaryExpression' && n.operator === '+') [n.left, n.right].forEach((e) => shownNames(code, e as AstNode, out));
  else if (n.type === 'SpreadElement') shownNames(code, n.argument as AstNode, out);
  else if (n.type === 'ObjectExpression') list(n.properties).forEach((x) => shownNames(code, (x.type === 'SpreadElement' ? x.argument : x.value) as AstNode, out));
  else if (n.type === 'CallExpression' && nodeText(code, n.callee as AstNode) === 'JSON.stringify') list(n.arguments).forEach((e) => shownNames(code, e, out));
  return out;
}

/** Project functions, by name, that only pass a parameter on to `reaches`. A name declared twice says nothing. */
function passing(files: Parsed[], reaches: (p: Parsed, n: AstNode, known: Map<string, Set<number>>) => AstNode[], called = /./): Passes {
  const functions = namedFunctions(files).filter((f) => /^\w+$/.test(f.name) && f.node.end! - f.node.start! < 2500);
  const count = new Map<string, number>();
  for (const f of functions) count.set(f.name, (count.get(f.name) ?? 0) + 1);
  const known = new Map<string, Set<number>>();
  for (let size = -1; size !== known.size;) {
    size = known.size;
    for (const f of functions) {
      // `deleteEntry(key)` may log as well, but whoever calls it did not mean to print.
      if (known.has(f.name) || !called.test(f.name) || count.get(f.name) !== 1 || /redact|mask|sanitiz|scrub/i.test(f.text)) continue;
      const params = list(f.node.params);
      const positions = new Set<number>();
      walkAst(f.node.body as AstNode, (n) => {
        for (const value of reaches(f.p, n, known)) for (const name of shownNames(f.p.code, value)) {
          const at = params.findIndex((x) => nameOf(x) === name);
          // A rest parameter stands for every argument from its place on.
          if (at >= 0) for (let i = at; i <= (params[at].type === 'RestElement' ? at + 6 : at); i++) positions.add(i);
        }
      });
      if (positions.size) known.set(f.name, positions);
    }
  }
  return known;
}

const own = (code: string, callee: AstNode) => (callee.type === 'Identifier' ? String(callee.name) : LOG.test(nodeText(code, callee)) ? '' : getMemberName(callee) ?? '');

/** `logDebug(message, ...details)` around `console.log`. */
export const logHelpers = (files: Parsed[]): Passes => passing(files, (p, n, known) => {
  if (n.type !== 'CallExpression') return [];
  if (LOG.test(nodeText(p.code, n.callee as AstNode))) return args(n);
  const positions = known.get(own(p.code, n.callee as AstNode));
  return positions ? args(n).filter((_, i) => positions.has(i)) : [];
}, /log|debug|trace|print|warn|info|error|report|audit/i);

/** `fail(ctx, message)` around `ctx.body = { message }`. */
export const answerHelpers = (files: Parsed[]): Passes => passing(files, (p, n) => {
  if (n.type === 'AssignmentExpression' && /^ctx\.(?:response\.)?body$/.test(nodeText(p.code, n.left as AstNode))) return [n.right as AstNode];
  return n.type === 'CallExpression' && /^(?:res|response|reply)\b[\s\S]*\.(?:json|send|end)$/.test(nodeText(p.code, n.callee as AstNode)) ? args(n).slice(0, 1) : [];
});

/** The positions a call hands to such a helper. */
export const passedOn = (p: Parsed, n: AstNode, helpers: Passes): AstNode[] => {
  const positions = n.type === 'CallExpression' ? helpers.get(own(p.code, n.callee as AstNode)) : undefined;
  return positions ? args(n).filter((_, i) => positions.has(i)) : [];
};

/** Whether a settings module keeps a password, key or PIN read from the environment among its fields. */
export const settingsHoldSecrets = (files: Parsed[]): boolean => files.some((p) => /(?:^|\/)(?:config|settings|env)[^/]*(?:\/index)?\.[cm]?[jt]s$/i.test(p.path)
  && /\b\w*(?:password|secret|pin|api_?key|token)['"]?\s*:\s*[^,;\n]*process\.env/i.test(uncommented(p.code)));

/** `console.debug('upload', config)`: the settings object as a whole, not a request configuration made on the spot. */
export function isWholeSettings(p: Parsed, n: AstNode): boolean {
  if (n.type !== 'Identifier' || !/^(?:app_?|server_?)?(?:config|settings)$/i.test(String(n.name))) return false;
  const name = String(n.name);
  return !/interceptors|axios/i.test(p.code) && !new RegExp(`\\b(?:const|let|var)\\s+${name}\\s*(?::[^=]+)?=(?!\\s*(?:await\\s+)?(?:require|import)\\b)|(?:\\(|,)\\s*${name}\\s*\\)\\s*=>|\\b${name}\\s*=>`).test(p.code);
}

const PASSWORD = /^(?:password|passwd|pwd|password_?hash|hashed_?password|ssn)$/i;

/** What a tool, prompt or resource of an AI server answers: `{ content: [{ type: 'text', text }] }`. */
function toolReplies(p: Parsed, out: RawDetection[]): void {
  if (!/\bcontents?\s*:\s*\[/.test(p.code) || !/process\.env|passw|pwd|ssn/i.test(p.code)) return;
  const scopes: AstNode[] = [];
  walkAst(p.ast, (n) => { if (isFunction(n)) scopes.push(n); });
  for (const scope of scopes) {
    const held = new Map<string, AstNode>();
    const replies: AstNode[] = [];
    walkAst(scope.body, (n) => {
      if (isFunction(n)) return false;
      if (n.type === 'VariableDeclarator' && n.init && nameOf(n.id as AstNode)) held.set(nameOf(n.id as AstNode), n.init as AstNode);
      const value = n.type === 'ReturnStatement' ? n.argument as AstNode | undefined : undefined;
      const content = value?.type === 'ObjectExpression' ? list(value.properties).find((x) => /^contents?$/.test(keyName(x)))?.value as AstNode | undefined : undefined;
      if (content?.type === 'ArrayExpression') list(content.elements).forEach((e) => { if (e.type === 'ObjectExpression') list(e.properties).filter((x) => keyName(x) === 'text').forEach((x) => replies.push(x.value as AstNode)); });
    });
    const seen = new Set<AstNode>();
    let done = false;
    const leak = (n: AstNode, rule: 'BE-ENV-EXPOSURE' | 'BE-USER-RECORD-EXPOSURE') => { if (!done) report(p, rule, n, out); done = true; };
    const visit = (n: AstNode | undefined | null): void => {
      if (!n || seen.has(n)) return;
      seen.add(n);
      const text = nodeText(p.code, n);
      if (text === 'process.env' || SECRET_ENV.test(text)) return leak(n, 'BE-ENV-EXPOSURE');
      switch (n.type) {
        case 'Identifier': return visit(held.get(String(n.name)));
        case 'MemberExpression': case 'OptionalMemberExpression':
          // `process.env[name]` with a name the caller sent.
          if (n.computed && nodeText(p.code, n.object as AstNode) === 'process.env' && (n.property as AstNode).type !== 'StringLiteral') leak(n, 'BE-ENV-EXPOSURE');
          else if (PASSWORD.test(getMemberName(n) ?? '') && !/^(?:args|input|params|req|request)\b/.test(text)) leak(n, 'BE-USER-RECORD-EXPOSURE');
          return;
        case 'TemplateLiteral': return list(n.expressions).forEach(visit);
        case 'ObjectExpression': return list(n.properties).forEach((x) => visit((x.type === 'SpreadElement' ? x.argument : x.value) as AstNode));
        case 'ArrayExpression': return list(n.elements).forEach(visit);
        case 'BinaryExpression': if (n.operator !== '+') return; visit(n.left as AstNode); return visit(n.right as AstNode);
        case 'LogicalExpression': visit(n.left as AstNode); return visit(n.right as AstNode);
        case 'ConditionalExpression': visit(n.consequent as AstNode); return visit(n.alternate as AstNode);
        case 'AwaitExpression': return visit(n.argument as AstNode);
        case 'CallExpression': {
          if (nodeText(p.code, n.callee as AstNode) === 'JSON.stringify') return visit(args(n)[0]);
          const method = getMemberName(n.callee as AstNode) ?? '';
          if (method === 'map') { const fn = args(n).find(isFunction); const body = fn?.body as AstNode | undefined; if (body?.type === 'BlockStatement') walkAst(body, (s) => { if (s.type === 'ReturnStatement') visit(s.argument as AstNode); }); else visit(body); }
          else if (/^(?:join|slice|trim|toString)$/.test(method)) visit((n.callee as AstNode).object as AstNode);
        }
      }
    };
    replies.forEach(visit);
  }
}

const TYPE_FIELD = /^\s*(password|password_?hash|hashed_?password|ssn|social_?security(?:_?number)?|cvv|totp_?secret)\s*(?:\([^)]*\))?\s*:/im;

/** A GraphQL output type that has a password field gives it to whoever asks for it by name. */
export function graphqlSecrets(files: IngestedFile[], out: RawDetection[]): void {
  for (const file of files) {
    if (!/\.(?:graphqls?|gql|[cm]?[jt]s)$/i.test(file.path) || !/\btype\s+\w+[^{;=]*\{/.test(file.content)) continue;
    const sdl = /\.(?:graphqls?|gql)$/i.test(file.path);
    if (!sdl && !/\btype\s+(?:Query|Mutation)\b/.test(file.content) && !/\bgql`|buildSchema\(|typeDefs/.test(file.content)) continue;
    for (const m of file.content.matchAll(/\btype\s+(\w+)[^{}=;]*\{([^{}]*)\}/g)) {
      const field = TYPE_FIELD.exec(m[2]);
      if (!field || /^(?:Query|Mutation|Subscription)$|Input$|Args$/.test(m[1])) continue;
      const line = file.content.slice(0, m.index + m[0].indexOf('{') + 1 + field.index + field[0].search(/\S/)).split('\n').length;
      report({ file, path: file.path, ast: { type: 'File' }, code: file.content }, 'BE-GRAPHQL-SECRET-FIELD', { type: 'File' }, out, line);
    }
  }
}

/** The same in classes: `@ObjectType() class User { @Field() password: string }`. */
function decoratedSecrets(p: Parsed, out: RawDetection[]): void {
  if (!/@ObjectType\(/.test(p.code)) return;
  const has = (n: AstNode, name: string) => list(n.decorators).some((d) => new RegExp(`^@${name}\\(`).test(nodeText(p.code, d)));
  walkAst(p.ast, (n) => {
    if (n.type !== 'ClassDeclaration' || !has(n, 'ObjectType')) return;
    for (const m of list((n.body as AstNode).body)) if (m.type === 'ClassProperty' && has(m, 'Field') && !has(m, 'Authorized') && PASSWORD.test(keyName(m))) report(p, 'BE-GRAPHQL-SECRET-FIELD', m, out, nodeLine(m.key as AstNode));
  });
}

const CREDENTIAL = /(?:^|[a-z_])(?:[Pp]assword|passwd|pwd)$|^pin$|(?:[a-z]P|_p)in$|(?:^|_)PIN$/;
const IDENTITY_COOKIE = /sess|token|auth|jwt|^sid$/i;

/** Cookies written through any of the usual interfaces, and what they hold. */
function cookieWrites(p: Parsed, out: RawDetection[]): void {
  if (!/cookie/i.test(p.code)) return;
  const jars = new Set([...p.code.matchAll(/\b(\w+)\s*=\s*(?:await\s+)?cookies\(\)/g)].map((m) => m[1]));
  const literals = new Map<string, AstNode>();
  walkAst(p.ast, (n) => { if (n.type === 'VariableDeclarator' && (n.init as AstNode | null)?.type === 'ObjectExpression') literals.set(nameOf(n.id as AstNode), n.init as AstNode); });
  walkAst(p.ast, (n) => {
    if (n.type !== 'CallExpression') return;
    const callee = nodeText(p.code, n.callee as AstNode);
    const jar = /^(?:\(\s*await\s+cookies\(\)\s*\)|cookies\(\)|(?:res|response|ctx|\w*[rR]esponse)\.cookies)\.set$/.test(callee) || jars.has(callee.replace(/\.set$/, '')) && callee.endsWith('.set');
    const express = /^(?:res|response|reply)\.(?:cookie|setCookie)$/.test(callee);
    if (!jar && !express && !/^Cookies?\.set$|^setCookie$/.test(callee)) return;
    const [first, second, third] = args(n);
    const field = (o: AstNode | undefined, name: string) => list(o?.properties).find((x) => x.type === 'ObjectProperty' && keyName(x) === name)?.value as AstNode | undefined;
    const single = jar && first?.type === 'ObjectExpression';
    const value = single ? field(first, 'value') : second;
    if (!first || !value) return;
    const inner = value.type === 'CallExpression' && /^String$|encodeURIComponent$/.test(nodeText(p.code, value.callee as AstNode)) ? args(value)[0] : value;
    // The secret itself comes back with every request and lies readable on the visitor's disk.
    if (inner && CREDENTIAL.test(getMemberName(inner) ?? nameOf(inner))) report(p, 'BE-CREDENTIAL-IN-COOKIE', n, out);
    const named = single ? field(first, 'name') : first;
    const name = getStringValue(named) ?? nodeText(p.code, named);
    if (/csrf|xsrf/i.test(name) || /^(?:''|""|null)$/.test(nodeText(p.code, value))) return;
    const given = single ? first : third;
    const options = given?.type === 'Identifier' ? literals.get(String(given.name)) : given;
    const account = IDENTITY_COOKIE.test(name) || IDENTITY_COOKIE.test(getMemberName(value) ?? nameOf(value));
    // `res.cookie('user', JSON.stringify(user))`: the whole account, in a cookie any script may read or change.
    if (express && !third && /^JSON\.stringify\(\s*(?:\w*[uU]ser|account|session)\w*\s*\)$/.test(nodeText(p.code, value)) && !IDENTITY_COOKIE.test(name)) return report(p, 'BE-INSECURE-COOKIE', n, out);
    if (!account || options?.type !== 'ObjectExpression' || list(options.properties).some((x) => x.type === 'SpreadElement')) return;
    const off = (flag: string) => { const v = field(options, flag); return !v || (v.type === 'BooleanLiteral' && v.value === false); };
    const age = field(options, 'maxAge');
    if (age && nodeText(p.code, age) === '0') return;
    const line = nodeLine(n);
    if (out.some((d) => d.ruleId === 'BE-INSECURE-COOKIE' && d.file === p.file.path && d.line === line)) return;
    if ((jar && (off('secure') || off('httpOnly'))) || (express && !field(options, 'secure'))) report(p, 'BE-INSECURE-COOKIE', n, out);
  });
}

/** A mail or page template filled by plain text replacement: whatever a visitor typed becomes markup. */
function filledTemplates(p: Parsed, out: RawDetection[]): void {
  if (!/<(?:html|table|body|div|p)\b/i.test(p.code) || /escape|sanitiz|purify|encodeURI|&lt;/i.test(p.code)) return;
  walkAst(p.ast, (n) => {
    if (n.type !== 'CallExpression' || !/^replace(?:All)?$/.test(getMemberName(n.callee as AstNode) ?? '')) return;
    const [pattern, value] = args(n);
    // Only a loop over given fields: one fixed placeholder may well hold a text of the project.
    if (!pattern || !value || !/^`\s*(?:\{\{|\$\{'\{|%|\[\[|<%)[^`]*\$\{[\w.]+\}|^new RegExp\(\s*(?:`[^`]*\{\{[^`]*\$\{|['"][^'"]*\{\{[^'"]*['"]\s*\+)/.test(nodeText(p.code, pattern))) return;
    if (!/^(?:Identifier|MemberExpression|OptionalMemberExpression|LogicalExpression)$|^CallExpression$/.test(value.type)) return;
    report(p, 'BE-TEMPLATE-UNESCAPED', n, out);
  });
}

/** `new WebSocketServer({ verifyClient: () => true })`: a check that was meant to look at the origin and says yes to all. */
function openSockets(p: Parsed, out: RawDetection[]): void {
  if (!/verifyClient/.test(p.code)) return;
  walkAst(p.ast, (n) => {
    if (!/^Object(?:Property|Method)$/.test(n.type) || keyName(n) !== 'verifyClient') return;
    const fn = (n.type === 'ObjectMethod' ? n : n.value) as AstNode;
    if (!isFunction(fn)) return;
    const body = uncommented(nodeText(p.code, fn.body as AstNode)).trim();
    const answers = [...body.matchAll(/\breturn\s+([^;\n]+)|\b(?:cb|callback|done|next)\(\s*([^,)]+)/g)].map((m) => (m[1] ?? m[2]).trim());
    if (body === 'true' || (answers.length > 0 && answers.every((a) => a === 'true'))) report(p, 'BE-WEBSOCKET-ANY-ORIGIN', n, out);
  });
}

/** An uploaded file written under the name, and so with the type, that the client gave it. */
function clientNamedUploads(p: Parsed, out: RawDetection[]): void {
  if (!/\.file\(\)|formData\(|@fastify\/multipart|formidable|busboy/.test(p.code)) return;
  // Any look at the type or extension is taken as the check.
  if (/mime_?type|extname|allowed|\.type\b|content-?type|file-?type|\.endsWith\(/i.test(uncommented(p.code))) return;
  walkAst(p.ast, (fn) => {
    if (!isFunction(fn)) return;
    const text = nodeText(p.code, fn.body as AstNode);
    if (!/(?:req|request)\.file\(\)|formData\(\)|\bfiles?\b/.test(text)) return;
    const carries = new Set<string>();
    const named = (n: AstNode | undefined): boolean => {
      const source = nodeText(p.code, n);
      return /\.(?:filename|originalFilename|originalname)\b/.test(source) || (/formData\(/.test(text) && /\bfile\.name\b/.test(source)) || [...carries].some((c) => new RegExp(`(?<![\\w.$])${c}(?![\\w$])`).test(source));
    };
    walkAst(fn.body, (n) => {
      if (isFunction(n)) return false;
      if (n.type === 'VariableDeclarator' && nameOf(n.id as AstNode) && n.init && named(n.init as AstNode)) carries.add(nameOf(n.id as AstNode));
      if (n.type === 'CallExpression' && /(?:^|\.)(?:createWriteStream|writeFile(?:Sync)?)$/.test(nodeText(p.code, n.callee as AstNode)) && named(args(n)[0])) report(p, 'BE-UPLOAD-CLIENT-NAME', n, out);
    });
  });
}

/** Next.js: `props: { back: context.query.back }` and later `router.replace(back)`, which leaves the site for any address. */
function queryRedirects(p: Parsed, out: RawDetection[]): void {
  if (!/getServerSideProps/.test(p.code) || !/router\.(?:push|replace)\(|location/.test(p.code)) return;
  const names = [...p.code.matchAll(/\b(\w+)\s*:\s*\(?\s*(?:\w+\.)?query\.\w+(?:\s+as\s+string\)?)?\s*(?:[,}\n]|\?\?|\|\|)/g)].map((m) => m[1]);
  if (!names.length || /startsWith\(\s*['"]\/|safe\w*(?:Redirect|Url|Path)|isRelative|new URL\(/i.test(p.code)) return;
  walkAst(p.ast, (n) => {
    const target = n.type === 'CallExpression' && /^(?:router|Router)\.(?:push|replace)$|location\.(?:assign|replace)$/.test(nodeText(p.code, n.callee as AstNode)) ? args(n)[0]
      : n.type === 'AssignmentExpression' && /(?:^|\.)location(?:\.href)?$/.test(nodeText(p.code, n.left as AstNode)) ? n.right as AstNode : undefined;
    const value = target?.type === 'LogicalExpression' ? target.left as AstNode : target;
    if (names.includes(nameOf(value))) report(p, 'FE-QUERY-REDIRECT', n, out);
  });
}

const HOOK_FIELD = /^(?:webhook|web_?hook_?ur[il]|callback_?ur[il]|notify_?ur[il]|hook_?ur[il])$/i;

/** An address a user saved in a record and the server later calls. */
function storedHooks(files: Parsed[], out: RawDetection[]): void {
  const code = files.map((p) => uncommented(p.code));
  // Somebody thought about where the address may lead.
  if (code.some((c) => /private_?ip|is_?private|ssrf|ipaddr|169\.254|127\\?\.|blocked_?hosts?|request-filtering-agent/i.test(c))) return;
  const saved = new Set<string>();
  for (const c of code) for (const m of c.matchAll(/\b(\w+)\s*:\s*(?:(?:req|request|ctx\.request)\.body|body|input|dto|data)\.(\w+)/g)) if (HOOK_FIELD.test(m[1])) saved.add(m[1]);
  if (!saved.size) return;
  for (const p of files) walkAst(p.ast, (n) => {
    if (n.type !== 'CallExpression' || !/^(?:fetch|axios(?:\.(?:post|get|request|put))?|got(?:\.post)?|needle\.\w+|this\.http(?:Service)?\.post)$/.test(nodeText(p.code, n.callee as AstNode))) return;
    const target = args(n)[0];
    if (target && /MemberExpression$/.test(target.type) && saved.has(getMemberName(target) ?? '') && !/^(?:config|process|env|settings)\b/.test(nodeText(p.code, target))) report(p, 'BE-STORED-WEBHOOK-SSRF', n, out);
  });
}

/** `CMD ["node", "--inspect=0.0.0.0:9229", "app.js"]` in the image that is deployed. */
export function openInspector(files: IngestedFile[], out: RawDetection[]): void {
  for (const file of files) {
    if (!/(?:^|\/)(?:Dockerfile|Procfile|(?:docker-)?compose\.ya?ml)$/i.test(file.path.replace(/\\/g, '/'))) continue;
    file.content.split('\n').forEach((line, i) => {
      if (!/^\s*#/.test(line) && /--inspect(?:-brk)?=(?:0\.0\.0\.0|\[?::\]?)/.test(line)) report({ file, path: file.path, ast: { type: 'File' }, code: file.content }, 'BE-DEBUG-INTERFACE', { type: 'File' }, out, i + 1);
    });
  }
}

export function leaks(files: Parsed[], out: RawDetection[]): void {
  for (const p of files) {
    toolReplies(p, out);
    decoratedSecrets(p, out);
    cookieWrites(p, out);
    filledTemplates(p, out);
    openSockets(p, out);
    clientNamedUploads(p, out);
    queryRedirects(p, out);
  }
  storedHooks(files, out);
}
