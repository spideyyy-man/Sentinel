/**
 * JS/TS rules that need the whole project (authorization, bearer routes) or a template file:
 * missing authorization, information exposure, mass assignment, sensitive logging, weak JWT options,
 * request-built regular expressions, and raw HTML in Svelte / HTML templates.
 */
import type { IngestedFile } from '../../shared/types';
import { getMemberName, getStringValue, nodeLine, nodeText, parseSourceAst, walkAst, type AstNode } from './astParser';
import { findEjsUnescapedOutput } from './ejsTemplateRules';
import { buildCodeEvidence } from './evidenceHelper';
import { extendedFinding, type ExtendedRuleId } from './extendedRules';
import type { RawDetection } from './layer1ConfigSecrets';

const ENGINE = 'Layer 2 — JS/TS Security Rules';
const JS_FILE = /\.[cm]?[jt]sx?$/i;
const TEST_PATH = /(?:^|\/)(?:tests?|__tests__|specs?|fixtures?|mocks?|e2e)\/|\.(?:test|spec)\.[cm]?[jt]sx?$/i;

const HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete']);
const AUTH_NAME = /auth|login|logged|signed|session|jwt|token|passport|protect|guard|verify|permission|role|admin|owner|acl|secure|credential|apikey|api_key/i;
const PLUMBING_NAME = /^(?:express\.|bodyParser|cors|helmet|morgan|compression|cookieParser|rateLimit|limiter|multer|upload|validat|sanitiz|json\b|urlencoded|csrf|csurf|logger|asyncHandler|catchAsync)/i;
const PUBLIC_PATH = /login|logout|sign-?in|sign-?up|register|auth|reset|forgot|verify|webhook|callback|contact|subscribe|newsletter|public|health|search/i;
const SELF_CHECK = /\b(?:req|request|ctx|ctx\.state)\??\.(?:user|session|auth)\b|\.authorization\b|['"]authorization['"]|\bjwt\b|isAuthenticated|verifyToken|checkAuth|api[_-]?key/i;
const DB_MUTATION = /\.(?:delete|deleteOne|deleteMany|destroy|remove|update|updateOne|updateMany|findByIdAndDelete|findByIdAndRemove|findByIdAndUpdate|findOneAndUpdate|findOneAndDelete|drop|truncate)\s*\(|\bDELETE\s+FROM\b|\bUPDATE\s+[\w"'`.]+\s+SET\b|\bDROP\s+TABLE\b/i;
const DB_ACCESS = /\.(?:find\w*|query|execute|create|insert\w*|save|select|aggregate)\s*\(|\bSELECT\s|\bINSERT\s+INTO\b/i;

const PRIVILEGED_FIELD = /^(?:role|roles|isAdmin|is_admin|admin|permissions|isStaff|isSuperuser|isVerified|balance|credits)$/;
const SENSITIVE_NAME = /^(?:pass|(?:new|old|current|confirm)_?[Pp]assword|\w+_secret|\w+Secret|password|passwd|pwd|passwordHash|password_hash|secret|clientSecret|token|accessToken|refreshToken|authToken|apiKey|api_key|authorization|cardNumber|creditCard|creditCardNumber|cvv|ssn|privateKey)$/i;
const LOG_CALL = /^(?:(?:this\.)?(?:console|logger|log|winston|pino|bunyan|_logger)|fastify\.log|req\.log)\.(?:log|info|warn|warning|error|debug|trace|fatal|verbose)$/;
/** `jwtToken`, `userAuthToken`, `private_key`: the secret is named by the end of the word. Paging and CSRF tokens are not secrets. */
const SECRET_SUFFIX = /(?<!(?:next|page|csrf|xsrf|cancel|cancellation|sync|continuation|device|push)[_-]?)(?:password|passwd|secret|token|api[_-]?key|private[_-]?key)$/i;
const isSensitiveName = (name: string) => SENSITIVE_NAME.test(name) || (!/^(?:is|has|num|max)[A-Z_]/.test(name) && SECRET_SUFFIX.test(name));
const REQUEST_TEXT = /\b(?:req|request|ctx\.request|ctx)\??\.(?:body|query|params)\b/;
const BUILTIN_CONSTRUCTORS = /^(?:Array|ArrayBuffer|Blob|Boolean|Buffer|Date|Error|TypeError|FormData|Headers|Map|Set|WeakMap|Number|Object|Promise|Proxy|RegExp|Request|Response|String|URL|URLSearchParams|Uint8Array|TextEncoder|TextDecoder|File)$/;

interface Parsed { file: IngestedFile; path: string; ast: AstNode; code: string }
type Fn = { node: AstNode; code: string };

const args = (n: AstNode) => (n.arguments as AstNode[] | undefined) ?? [];
const isFunction = (n: AstNode | undefined) => !!n && /Function(?:Expression|Declaration)$|ArrowFunctionExpression|ObjectMethod|ClassMethod/.test(n.type);
const keyName = (p: AstNode) => String((p.key as AstNode | undefined)?.name ?? getStringValue(p.key as AstNode) ?? '');
const paramName = (p: AstNode | undefined): string => (p?.type === 'Identifier' ? String(p.name) : '');

function report(p: Parsed, ruleId: ExtendedRuleId, node: AstNode, out: RawDetection[], lineOverride?: number) {
  const line = lineOverride ?? nodeLine(node);
  out.push({
    ...extendedFinding(ruleId, line),
    engine: ENGINE,
    file: p.file.path,
    line,
    evidence: buildCodeEvidence(p.file, line, ENGINE),
  });
}

// --- Project facts ---

function collectDeclarations(files: Parsed[]) {
  const functions = new Map<string, Fn>();
  for (const { ast, code } of files) {
    walkAst(ast, (n) => {
      if (n.type === 'FunctionDeclaration') functions.set(paramName(n.id as AstNode), { node: n, code });
      if (n.type === 'VariableDeclarator' && isFunction(n.init as AstNode)) functions.set(paramName(n.id as AstNode), { node: n.init as AstNode, code });
      if (n.type === 'AssignmentExpression' && isFunction(n.right as AstNode)) {
        const name = getMemberName(n.left as AstNode);
        if (name) functions.set(name, { node: n.right as AstNode, code });
      }
    });
  }
  return functions;
}

interface Route { p: Parsed; node: AstNode; method: string; path: string; middleware: string[]; handler: Fn | null }

function collectRoutes(files: Parsed[], functions: Map<string, Fn>) {
  const routes: Route[] = [];
  let usesAuth = false;
  let globalAuth = false;
  for (const p of files) {
    if (/\b(?:passport|express-jwt|express-session|jsonwebtoken|req\.session|isAuthenticated)\b/.test(p.code)) usesAuth = true;
    walkAst(p.ast, (n) => {
      if (n.type !== 'CallExpression') return;
      const callee = n.callee as AstNode;
      const method = getMemberName(callee);
      if (!method) return;
      const list = args(n);
      if (method === 'use') {
        const text = list.map((a) => nodeText(p.code, a)).join(' ');
        if (list.some((a) => a.type !== 'StringLiteral' && /auth|protect|guard|requireLogin|isLoggedIn|verifyToken|jwt\(/i.test(nodeText(p.code, a)) && !/authRout|auth_rout|session\(|passport\.(?:initialize|session)/i.test(text))) globalAuth = true;
        return;
      }
      const path = getStringValue(list[0]);
      if (!HTTP_METHODS.has(method) || !path?.startsWith('/') || list.length < 2) return;
      const last = list[list.length - 1];
      const handlerName = paramName(last) || getMemberName(last) || '';
      const handler = isFunction(last) ? { node: last, code: p.code } : functions.get(handlerName) ?? null;
      const middleware = list.slice(1, -1).map((a) => nodeText(p.code, a));
      if (middleware.some((m) => AUTH_NAME.test(m))) usesAuth = true;
      routes.push({ p, node: n, method, path, middleware, handler });
    });
  }
  return { routes, usesAuth, globalAuth };
}

/** A route with no authentication middleware and no identity check that changes or lists protected data. */
function missingAuthorization(files: Parsed[], functions: Map<string, Fn>, out: RawDetection[]) {
  const { routes, usesAuth, globalAuth } = collectRoutes(files, functions);
  // Without any sign of authentication the app may be public by design; with a global guard every route is covered.
  if (!usesAuth || globalAuth) return;
  for (const r of routes) {
    if (!r.handler || PUBLIC_PATH.test(r.path)) continue;
    if (r.middleware.some((m) => !PLUMBING_NAME.test(m.trim()))) continue;
    const body = nodeText(r.handler.code, r.handler.node);
    if (SELF_CHECK.test(body)) continue;
    const mutates = r.method !== 'get' && DB_MUTATION.test(body);
    const admin = /\/admin\b/i.test(r.path) && (DB_ACCESS.test(body) || DB_MUTATION.test(body));
    const listsAccounts = r.method === 'get' && /\/(?:users|accounts|customers)\/?$/i.test(r.path) && DB_ACCESS.test(body);
    if (mutates || admin || listsAccounts) report(r.p, 'BE-MISSING-AUTHZ', r.node, out);
  }
}

/** GraphQL resolvers reach data without a route guard; the context argument is where identity arrives. */
function unguardedResolvers(p: Parsed, out: RawDetection[]) {
  if (/graphql-shield|@Authorized|@UseGuards/.test(p.code)) return;
  const check = (name: string, fn: AstNode, mutation: boolean) => {
    if (/^(?:login|signIn|signin|register|signUp|signup|createUser|refreshToken|resetPassword|forgotPassword)$/i.test(name)) return;
    const params = (fn.params as AstNode[] | undefined) ?? [];
    const context = params[2] ? nodeText(p.code, params[2]) : '';
    const body = nodeText(p.code, fn.body as AstNode);
    const contextName = /^\w+$/.test(context) ? new RegExp(`\\b${context}\\b`) : null;
    if ((context && !contextName) || contextName?.test(body) || /\b(?:context|ctx)\b|requireAuth|checkAuth|authorize|permission/i.test(body)) return;
    const byArgument = params.length > 1 && /\bargs\b|\bid\b/.test(body) && (DB_ACCESS.test(body) || DB_MUTATION.test(body));
    const listsUsers = /users?|accounts?/i.test(name) && DB_ACCESS.test(body);
    if (mutation ? DB_ACCESS.test(body) || DB_MUTATION.test(body) : byArgument || listsUsers) report(p, 'BE-MISSING-AUTHZ', fn, out);
  };
  walkAst(p.ast, (n) => {
    if ((n.type === 'ObjectProperty' || n.type === 'VariableDeclarator')) {
      const name = n.type === 'ObjectProperty' ? keyName(n) : paramName(n.id as AstNode);
      const value = (n.type === 'ObjectProperty' ? n.value : n.init) as AstNode | undefined;
      if (/^(?:Query|Mutation)$/.test(name) && value?.type === 'ObjectExpression') {
        for (const prop of (value.properties as AstNode[]) ?? []) {
          const fn = prop.type === 'ObjectMethod' ? prop : (prop.value as AstNode | undefined);
          if (fn && isFunction(fn)) check(keyName(prop), fn, name === 'Mutation');
        }
      }
    }
    // graphql-js: `field: { args, resolve(parent, args) {...} }`
    if (/graphql/i.test(p.code) && n.type === 'ObjectProperty' && n.value && (n.value as AstNode).type === 'ObjectExpression') {
      const props = ((n.value as AstNode).properties as AstNode[]) ?? [];
      const resolve = props.find((x) => keyName(x) === 'resolve');
      const fn = resolve?.type === 'ObjectMethod' ? resolve : (resolve?.value as AstNode | undefined);
      const hasArgs = props.some((x) => keyName(x) === 'args');
      if (fn && isFunction(fn) && hasArgs) check(keyName(n), fn, DB_MUTATION.test(nodeText(p.code, fn)));
    }
  });
}

/** NestJS: the project guards some handlers, and this state-changing one has no guard at all. */
function unguardedControllers(files: Parsed[], out: RawDetection[]) {
  if (!files.some((p) => p.code.includes('@UseGuards')) || files.some((p) => /\bAPP_GUARD\b|\.useGlobalGuards\(/.test(p.code))) return;
  const names = (n: AstNode) => ((n.decorators as AstNode[] | undefined) ?? []).map((d) => {
    const e = d.expression as AstNode;
    return { name: String(((e.callee as AstNode | undefined) ?? e).name ?? ''), node: d };
  });
  for (const p of files) {
    walkAst(p.ast, (n) => {
      if (n.type !== 'ClassDeclaration') return;
      const own = names(n);
      if (!own.some((d) => d.name === 'Controller') || own.some((d) => d.name === 'UseGuards')) return;
      for (const m of ((n.body as AstNode).body as AstNode[]) ?? []) {
        // Creating your own account is public by definition.
        if (m.type !== 'ClassMethod' || PUBLIC_PATH.test(keyName(m)) || /^(?:create|register)\w*(?:user|account)$/i.test(keyName(m))) continue;
        const found = names(m);
        const route = found.find((d) => /^(?:Post|Put|Patch|Delete)$/.test(d.name));
        const guardedHere = found.some((d) => /^(?:UseGuards|Public|Roles|Auth\w*)$/.test(d.name));
        if (route && !guardedHere) report(p, 'BE-MISSING-AUTHZ', route.node, out);
        // Reads of operational or bulk account data need a guard as much as writes do.
        const read = found.find((d) => d.name === 'Get');
        if (read && !guardedHere) {
          const segment = (d: { node: AstNode } | undefined) => getStringValue(((d?.node.expression as AstNode | undefined)?.arguments as AstNode[] | undefined)?.[0] as AstNode) ?? '';
          const path = `/${segment(own.find((d) => d.name === 'Controller'))}/${segment(read)}`.replace(/\/+/g, '/').replace(/\/$/, '');
          if (/\/(?:admin|config|env|system|debug|internal|export|dump)(?:\/|$)|\/(?:users|accounts|customers)$/i.test(path)) report(p, 'BE-MISSING-AUTHZ', read.node, out);
        }
      }
    });
  }
}

// --- Per-file rules ---

/** Names bound directly to the request body: `const data = req.body`. */
function bodyAliases(p: Parsed) {
  const names = new Set<string>();
  walkAst(p.ast, (n) => {
    if (n.type === 'VariableDeclarator' && paramName(n.id as AstNode) && /^(?:req|request|ctx\.request)\.body$/.test(nodeText(p.code, n.init as AstNode))) {
      names.add(paramName(n.id as AstNode));
    }
  });
  return names;
}

function isWholeBody(p: Parsed, n: AstNode | undefined, aliases: Set<string>): boolean {
  if (!n) return false;
  if (/^(?:req|request|ctx\.request)\.body$/.test(nodeText(p.code, n))) return true;
  if (n.type === 'Identifier') return aliases.has(String(n.name));
  if (n.type === 'TSAsExpression') return isWholeBody(p, n.expression as AstNode, aliases);
  if (n.type === 'ObjectExpression') {
    return ((n.properties as AstNode[]) ?? []).some((x) =>
      x.type === 'SpreadElement' ? isWholeBody(p, x.argument as AstNode, aliases)
        : /^(?:\$set|data)$/.test(keyName(x)) && isWholeBody(p, x.value as AstNode, aliases));
  }
  return false;
}

function massAssignment(p: Parsed, out: RawDetection[]) {
  const aliases = bodyAliases(p);
  walkAst(p.ast, (n) => {
    if (n.type === 'NewExpression') {
      const name = nodeText(p.code, n.callee as AstNode);
      const last = name.split('.').pop()!;
      if (/^[A-Z]/.test(last) && !BUILTIN_CONSTRUCTORS.test(last) && isWholeBody(p, args(n)[0], aliases)) report(p, 'BE-MASS-ASSIGNMENT', n, out);
    }
    if (n.type === 'CallExpression') {
      const callee = n.callee as AstNode;
      const method = getMemberName(callee);
      if (!method) return;
      const receiver = nodeText(p.code, callee.object as AstNode);
      if (!/^(?:[\w$]+\.)*(?:[A-Z]\w*|\w*(?:[Mm]odel|[Cc]ollection|[Rr]epo|[Dd]b|prisma)\w*)(?:\.\w+|\([^()]*\))*$/.test(receiver)) return;
      const creates = /^(?:create|insert|insertOne|insertMany|bulkCreate|build)$/.test(method) && receiver !== 'Object';
      const updates = /^(?:update|updateOne|updateMany|findByIdAndUpdate|findOneAndUpdate|findByPkAndUpdate|upsert)$/.test(method);
      if ((creates && isWholeBody(p, args(n)[0], aliases)) || (updates && args(n).some((a) => isWholeBody(p, a, aliases)))) {
        report(p, 'BE-MASS-ASSIGNMENT', n, out);
      }
    }
    // `role: req.body.role || 'user'`, `user.isAdmin = req.body.isAdmin`
    const bound = n.type === 'ObjectProperty' ? [keyName(n), n.value] : n.type === 'AssignmentExpression' ? [getMemberName(n.left as AstNode) ?? '', n.right] : null;
    if (bound && PRIVILEGED_FIELD.test(bound[0] as string)) {
      const value = nodeText(p.code, bound[1] as AstNode);
      if (/^(?:String\(|Boolean\(|Number\()?\s*(?:req|request|ctx\.request)\.body\b/.test(value) && !/[=!]==?|\.includes\(/.test(value)) {
        report(p, 'BE-MASS-ASSIGNMENT', n, out);
      }
    }
  });
}

/** Variables and functions whose object carries a password, token or key: `const creds = { password }`. */
function secretHolders(p: Parsed) {
  const names = new Set<string>();
  const carries = (n: AstNode | undefined) => n?.type === 'ObjectExpression' && ((n.properties as AstNode[]) ?? []).some((x) =>
    x.type === 'ObjectProperty' && SENSITIVE_NAME.test(keyName(x)) && /MemberExpression|Identifier/.test((x.value as AstNode).type));
  walkAst(p.ast, (n) => {
    if (n.type === 'VariableDeclarator' && carries(n.init as AstNode)) names.add(paramName(n.id as AstNode));
    // `update.password = req.body.password` fills the object one field at a time.
    if (n.type === 'AssignmentExpression' && /MemberExpression|Identifier/.test((n.right as AstNode).type) && SENSITIVE_NAME.test(getMemberName(n.left as AstNode) ?? '')) {
      const target = paramName((n.left as AstNode).object as AstNode);
      if (target && !/^(?:req|request|process|config|module|exports)$/.test(target) && nodeText(p.code, n.right as AstNode) !== 'undefined') names.add(target);
    }
    if (n.type === 'FunctionDeclaration' && ((n.body as AstNode).body as AstNode[]).some((s) => s.type === 'ReturnStatement' && carries(s.argument as AstNode))) {
      names.add(`${paramName(n.id as AstNode)}()`);
    }
  });
  return names;
}

/** Sensitive values named inside an expression that is actually evaluated into the output. */
function namesSensitiveValue(p: Parsed, n: AstNode, held: Set<string>): boolean {
  if (n.type === 'Identifier') return isSensitiveName(String(n.name)) || held.has(String(n.name));
  if (n.type === 'CallExpression' && held.has(`${nodeText(p.code, n.callee as AstNode)}()`)) return true;
  if (n.type === 'MemberExpression' || n.type === 'OptionalMemberExpression') {
    const member = getMemberName(n) ?? getStringValue(n.property as AstNode) ?? '';
    // A whole session holds the identity and whatever tokens were put in it.
    return isSensitiveName(member) || /^(?:req|request|ctx)\.(?:body|headers|session)$/.test(nodeText(p.code, n));
  }
  if (n.type === 'TemplateLiteral') return ((n.expressions as AstNode[]) ?? []).some((e) => namesSensitiveValue(p, e, held));
  if (n.type === 'BinaryExpression') return n.operator === '+' && (namesSensitiveValue(p, n.left as AstNode, held) || namesSensitiveValue(p, n.right as AstNode, held));
  if (n.type === 'LogicalExpression') return namesSensitiveValue(p, n.left as AstNode, held) || namesSensitiveValue(p, n.right as AstNode, held);
  if (n.type === 'ObjectExpression') {
    return ((n.properties as AstNode[]) ?? []).some((x) => namesSensitiveValue(p, (x.type === 'SpreadElement' ? x.argument : x.value) as AstNode, held));
  }
  if (n.type === 'CallExpression') return /^JSON\.stringify$/.test(nodeText(p.code, n.callee as AstNode)) && args(n).some((a) => namesSensitiveValue(p, a, held));
  return false;
}

function logging(p: Parsed, out: RawDetection[]) {
  const held = secretHolders(p);
  const records = fullUserRecords(p);
  const isRecord = (a: AstNode) => a.type === 'Identifier' && records.some((r) => r.name === a.name && r.scope.start! <= a.start! && r.scope.end! >= a.end!);
  walkAst(p.ast, (n) => {
    if (n.type !== 'CallExpression' || !LOG_CALL.test(nodeText(p.code, n.callee as AstNode))) return;
    const list = args(n);
    if (list.some((a) => namesSensitiveValue(p, a, held) || isRecord(a))) report(p, 'BE-SENSITIVE-LOG', n, out);
    else if (list.some((a) => (a.type === 'TemplateLiteral' || (a.type === 'BinaryExpression' && a.operator === '+')) && REQUEST_TEXT.test(nodeText(p.code, a)))) {
      report(p, 'BE-LOG-INJECTION', n, out);
    }
  });
}

/** `res.send(...)`, `res.status(500).json(...)`, `response.end(...)`. */
function responseBody(p: Parsed, n: AstNode): AstNode | undefined {
  if (n.type !== 'CallExpression') return;
  const callee = n.callee as AstNode;
  if (!/^(?:send|json|write|end|jsonp)$/.test(getMemberName(callee) ?? '')) return;
  return /^(?:res|response|reply)\b/.test(nodeText(p.code, callee.object as AstNode)) ? args(n)[0] : undefined;
}

const ERROR_NAME = /^(?:e|ex|err|error|exception)$/;

function isRawError(p: Parsed, n: AstNode): boolean {
  if (n.type === 'Identifier') return ERROR_NAME.test(String(n.name));
  if (getMemberName(n) === 'stack') return ERROR_NAME.test(nodeText(p.code, n.object as AstNode));
  if (n.type === 'TemplateLiteral') return ((n.expressions as AstNode[]) ?? []).some((x) => isRawError(p, x));
  if (n.type === 'BinaryExpression' && n.operator === '+') return isRawError(p, n.left as AstNode) || isRawError(p, n.right as AstNode);
  if (n.type === 'ObjectExpression') return ((n.properties as AstNode[]) ?? []).some((x) => x.type === 'ObjectProperty' && isRawError(p, x.value as AstNode));
  return false;
}

/** Variables holding one full account record, with password hash and tokens still on it. */
function fullUserRecords(p: Parsed) {
  // A name holds a record only inside the function that loaded it: `rows` in another handler is another value.
  const names: { name: string; scope: AstNode }[] = [];
  const functions: AstNode[] = [];
  walkAst(p.ast, (n) => {
    if (isFunction(n)) functions.push(n);
  });
  const enclosing = (n: AstNode) => functions.filter((f) => f.start! <= n.start! && f.end! >= n.end!).pop() ?? p.ast;
  if (/select\s*:\s*false|toJSON\s*[(:=]|delete\s+\w+(?:\.\w+)*\.password|\.password\s*=\s*undefined/.test(p.code)) return names;
  // Model calls, and the native MongoDB driver's `collection('users')`.
  const loads = /\b(?:User|Users|Account|Member|Admin|UserModel|db\.user|prisma\.user)\w*\.(?:findOne|findAll|findById|findByPk|findUnique|findFirst)\s*\(|\bcollection\(\s*['"]users['"]\s*\)\s*\.\s*(?:findOne|find\([^()]*\)(?:\s*\.\s*\w+\([^()]*\))*\s*\.\s*toArray)\s*\(/;
  const projected = /\.select\s*\(|\battributes\b|\bprojection\b|\bselect\s*:|-password|password['"]?\s*:\s*(?:0|false)\b/;
  // A commented-out query is not a query.
  const uncommented = (text: string) => text.replace(/\/\*[\s\S]*?\*\/|(?<![:'"\\])\/\/[^\n]*/g, '');
  walkAst(p.ast, (n) => {
    if (n.type === 'VariableDeclarator') {
      const text = uncommented(nodeText(p.code, n.init as AstNode));
      // Only the query itself: a load inside the `.then` chain belongs to another name.
      if (paramName(n.id as AstNode) && loads.test(text.split(/=>|\bfunction\b/)[0]) && !projected.test(text)) names.push({ name: paramName(n.id as AstNode), scope: enclosing(n) });
    }
    if (n.type === 'CallExpression') {
      const text = uncommented(nodeText(p.code, n.callee as AstNode));
      const callback = args(n).find((a) => isFunction(a));
      if (callback && loads.test(`${text}(`) && !projected.test(nodeText(p.code, n))) {
        // `.then((user) => ...)` hands over the record first; a Node callback hands it over after the error.
        const position = getMemberName(n.callee as AstNode) === 'then' ? 0 : 1;
        const record = paramName(((callback.params as AstNode[]) ?? [])[position]);
        if (record) names.push({ name: record, scope: callback });
      }
    }
  });
  return names;
}

/** What frameworks without `res.send` answer with: NestJS return values and thrown exception bodies. */
function returnedBodies(p: Parsed): AstNode[] {
  const bodies: AstNode[] = [];
  const decorated = (n: AstNode, pattern: RegExp) => ((n.decorators as AstNode[] | undefined) ?? []).some((d) => {
    const e = d.expression as AstNode;
    return pattern.test(String(((e.callee as AstNode | undefined) ?? e).name ?? ''));
  });
  walkAst(p.ast, (n) => {
    if (n.type === 'ClassMethod' && decorated(n, /^(?:Get|Post|Put|Patch|Delete|All)$/)) {
      walkAst(n.body as AstNode, (s) => {
        if (s.type === 'ReturnStatement' && s.argument) bodies.push(s.argument as AstNode);
      });
    }
    if (n.type === 'NewExpression' && /(?:Http|[A-Z]\w+)Exception$/.test(nodeText(p.code, n.callee as AstNode)) && args(n)[0]) bodies.push(args(n)[0]);
  });
  return bodies;
}

const SECRET_ENV = /^process\.env\.\w*(?:SECRET|PASSWORD|PRIVATE_KEY|API_KEY|TOKEN|DATABASE_URL|DB_URL|CONNECTION_STRING|_DSN)$/;

/** Secrets, stacks and passwords placed anywhere inside a response value. */
function leaksInside(p: Parsed, body: AstNode, deep: boolean, out: RawDetection[]) {
  const visit = (v: AstNode | undefined, key: string): void => {
    if (!v) return;
    if (v.type === 'ObjectExpression') {
      for (const x of (v.properties as AstNode[]) ?? []) {
        if (x.type === 'SpreadElement') visit(x.argument as AstNode, '');
        else if (x.type === 'ObjectProperty') visit(x.value as AstNode, keyName(x));
      }
      return;
    }
    if (v.type === 'ArrayExpression') return void ((v.elements as (AstNode | null)[]) ?? []).forEach((e) => visit(e ?? undefined, key));
    if (v.type === 'ConditionalExpression') {
      // A value shown only outside production is not the production response.
      if (/NODE_ENV/.test(nodeText(p.code, v.test as AstNode))) return;
      visit(v.consequent as AstNode, key);
      return visit(v.alternate as AstNode, key);
    }
    if (v.type === 'LogicalExpression') {
      visit(v.left as AstNode, key);
      return visit(v.right as AstNode, key);
    }
    const text = nodeText(p.code, v);
    if (SECRET_ENV.test(text) || (deep && text === 'process.env')) return report(p, 'BE-ENV-EXPOSURE', v, out);
    if (!deep) return;
    if (getMemberName(v) === 'stack' && ERROR_NAME.test(nodeText(p.code, v.object as AstNode))) return report(p, 'BE-ERROR-EXPOSURE', v, out);
    if (/^\w*password(?:Hash)?$/i.test(key) && /password(?:Hash)?$/i.test(v.type === 'Identifier' ? String(v.name) : getMemberName(v) ?? '')) report(p, 'BE-USER-RECORD-EXPOSURE', v, out);
  };
  visit(body, '');
}

function passwordInQuery(p: Parsed, out: RawDetection[]) {
  walkAst(p.ast, (n) => {
    if (n.type !== 'CallExpression' || getMemberName(n.callee as AstNode) !== 'get') return;
    const [route, ...rest] = args(n);
    if (!getStringValue(route)?.startsWith('/')) return;
    const handler = rest[rest.length - 1];
    if (!isFunction(handler)) return;
    walkAst(handler, (m) => {
      if (/MemberExpression$/.test(m.type) && /^(?:req|request)\.query\.(?:password|passwd|pwd)$/.test(nodeText(p.code, m))) report(p, 'BE-PASSWORD-IN-QUERY', m, out);
    });
  });
}

function exposure(p: Parsed, out: RawDetection[]) {
  const records = fullUserRecords(p);
  for (const body of returnedBodies(p)) leaksInside(p, body, true, out);
  walkAst(p.ast, (n) => {
    // A password placed in a token is readable by anyone who holds the token.
    if (n.type === 'CallExpression' && /^(?:(?:jwt|jsonwebtoken)\.sign|(?:this\.)?jwtService\.sign(?:Async)?)$/i.test(nodeText(p.code, n.callee as AstNode))) {
      const payload = args(n)[0];
      if (payload?.type === 'ObjectExpression' && ((payload.properties as AstNode[]) ?? []).some((x) => x.type === 'ObjectProperty' && /^(?:password|passwordHash)$/i.test(keyName(x)))) {
        report(p, 'BE-USER-RECORD-EXPOSURE', n, out);
      }
    }
    const body = responseBody(p, n);
    if (!body) return;
    const text = nodeText(p.code, body);
    // Only nested secrets here; the checks below cover the top level of an Express body.
    if (body.type === 'ObjectExpression') leaksInside(p, body, false, out);
    // Fastify routes `reply.send(error)` to its error handler, which is the intended way to fail.
    const framework = body.type === 'Identifier' && /^reply\b/.test(nodeText(p.code, n.callee as AstNode));
    // Layer 2 already reports `{ error: err }` and `err.stack` passed to res.json().
    const alreadyReported = getMemberName(n.callee as AstNode) === 'json' && /\b(?:err|error)\.stack\b|\{\s*(?:error|err)\s*:\s*(?:err|error)\s*\}/.test(text);
    if (!alreadyReported && !framework && isRawError(p, body)) report(p, 'BE-ERROR-EXPOSURE', n, out);
    const values = body.type === 'ObjectExpression' ? ((body.properties as AstNode[]) ?? []).map((x) => (x.type === 'SpreadElement' ? x.argument : x.value) as AstNode) : [body];
    if (values.some((v) => nodeText(p.code, v) === 'process.env')) report(p, 'BE-ENV-EXPOSURE', n, out);
    const leaksField = body.type === 'ObjectExpression' && ((body.properties as AstNode[]) ?? []).some((x) =>
      x.type === 'ObjectProperty' && /^(?:password|passwordHash|password_hash)$/i.test(keyName(x)) && /MemberExpression|Identifier/.test((x.value as AstNode).type));
    if (leaksField || values.some((v) => v.type === 'Identifier' && records.some((r) => r.name === v.name && r.scope.start! <= n.start! && r.scope.end! >= n.end!))) report(p, 'BE-USER-RECORD-EXPOSURE', n, out);
  });
}

function jwtOptions(p: Parsed, out: RawDetection[]) {
  const objects = new Map<string, string>();
  const weakOption = new Map<string, number>();
  walkAst(p.ast, (n) => {
    if (n.type === 'VariableDeclarator' && (n.init as AstNode | undefined)?.type === 'ObjectExpression') {
      objects.set(paramName(n.id as AstNode), nodeText(p.code, n.init as AstNode));
      const weak = ((n.init as AstNode).properties as AstNode[]).find((x) => /^(?:ignoreExpiration\s*:\s*true|algorithms\s*:[^\]]*["'`]none["'`])/i.test(nodeText(p.code, x)));
      if (weak) weakOption.set(paramName(n.id as AstNode), nodeLine(weak));
    }
  });
  // `process.env.JWT_SECRET || 'changeme'` signs with a public value whenever the variable is unset.
  const fallback = /^process\.env\.\w+\s*(?:\|\||\?\?)\s*(['"`])[^'"`$]+\1$/;
  const weakKeys = new Map<string, AstNode>();
  const literalKeys = new Set<string>();
  walkAst(p.ast, (n) => {
    if (n.type === 'VariableDeclarator' && n.init && fallback.test(nodeText(p.code, n.init as AstNode))) weakKeys.set(paramName(n.id as AstNode), n.init as AstNode);
    const init = n.init as AstNode | undefined;
    if (n.type === 'VariableDeclarator' && init?.type === 'StringLiteral' && String(init.value).length >= 8) literalKeys.add(paramName(n.id as AstNode));
  });
  walkAst(p.ast, (n) => {
    if (n.type !== 'CallExpression' || !/^(?:jwt|jsonwebtoken)\.(?:sign|verify)$/i.test(nodeText(p.code, n.callee as AstNode))) return;
    const key = args(n)[1];
    const held = key?.type === 'Identifier' ? weakKeys.get(String(key.name)) : undefined;
    // Point at the literal, which is what has to be removed.
    if (key && (fallback.test(nodeText(p.code, key)) || held)) report(p, 'BE-JWT-FALLBACK-SECRET', n, out, nodeLine(((held ?? key).right as AstNode | undefined) ?? held ?? key));
    else if (key?.type === 'Identifier' && literalKeys.has(String(key.name))) report(p, 'BE-JWT-HARDCODED-SECRET', n, out);
  });
  walkAst(p.ast, (n) => {
    if (n.type !== 'CallExpression' || !/^(?:jwt|jsonwebtoken)\.verify$/i.test(nodeText(p.code, n.callee as AstNode))) return;
    const options = args(n)[2];
    if (!options) return;
    const held = options.type === 'Identifier' ? objects.get(String(options.name)) : undefined;
    const text = (held ?? nodeText(p.code, options)).replace(/\.\.\.(\w+)/g, (all, name: string) => objects.get(name) ?? all);
    // An inline "none" list is reported by the Layer 2 algorithm rule; a variable is only visible here.
    if (/ignoreExpiration\s*:\s*true/.test(text) || (held && /algorithms\s*:\s*\[[^\]]*["'`]none["'`]/i.test(held)) || /algorithms\s*:\s*\[?[^\]}]*\b(?:header|decoded)[\w?]*\??\.alg\b/.test(text)) {
      // With options held in a variable, point at the setting that weakens the check.
      report(p, 'BE-JWT-WEAK-OPTIONS', n, out, held ? weakOption.get(String(options.name)) : undefined);
    }
  });
}

function requestRegExp(p: Parsed, out: RawDetection[]) {
  const tainted = new Set<string>();
  walkAst(p.ast, (n) => {
    if (n.type === 'VariableDeclarator' && REQUEST_TEXT.test(nodeText(p.code, n.init as AstNode))) {
      const id = n.id as AstNode;
      if (id.type === 'ObjectPattern') for (const x of (id.properties as AstNode[]) ?? []) tainted.add(paramName(x.value as AstNode));
      else if (/^(?:req|request|ctx)\b/.test(nodeText(p.code, n.init as AstNode))) tainted.add(paramName(id));
    }
    if ((n.type === 'NewExpression' || n.type === 'CallExpression') && nodeText(p.code, n.callee as AstNode) === 'RegExp') {
      const first = args(n)[0];
      if (!first) return;
      const text = nodeText(p.code, first);
      if (/escape/i.test(text)) return;
      if (REQUEST_TEXT.test(text) || (first.type === 'Identifier' && tainted.has(String(first.name)))) report(p, 'BE-REGEXP-INJECTION', n, out);
    }
  });
}

/** Server code that reads claims by base64-decoding the payload segment, with no signature check. */
function handDecodedJwt(p: Parsed, out: RawDetection[]) {
  if (!/\b(?:req|request|ctx)\.(?:cookies|headers|get\()/.test(p.code)) return;
  walkAst(p.ast, (n) => {
    if (!isFunction(n)) return;
    const body = nodeText(p.code, n);
    if (/\.verify\s*\(|jwtVerify/.test(body)) return;
    walkAst(n, (c) => {
      if (c.type === 'CallExpression' && nodeText(p.code, c.callee as AstNode) === 'JSON.parse' && /\.split\(\s*['"`]\.['"`]\s*\)\s*\[\s*1\s*\][\s\S]*base64|base64[\s\S]*\.split\(\s*['"`]\.['"`]\s*\)\s*\[\s*1\s*\]|atob\([\s\S]*\.split\(\s*['"`]\.['"`]\s*\)\s*\[\s*1\s*\]/.test(nodeText(p.code, c))) {
        report(p, 'BE-JWT-HAND-DECODED', c, out);
      }
    });
  });
}

/** Tokens without expiry, sessions kept across login, and weakly or never hashed passwords. */
function accountRules(p: Parsed, out: RawDetection[], project: { regenerates: boolean; hashes: boolean }) {
  const objects = new Map<string, string>();
  const fromRequest = new Set<string>();
  walkAst(p.ast, (n) => {
    if (n.type !== 'VariableDeclarator' || !n.init) return;
    const id = n.id as AstNode;
    const init = nodeText(p.code, n.init as AstNode);
    if ((n.init as AstNode).type === 'ObjectExpression') objects.set(paramName(id), init);
    if (!/^(?:req|request|ctx\.request)\.body\b/.test(init)) return;
    if (id.type === 'ObjectPattern') for (const x of (id.properties as AstNode[]) ?? []) fromRequest.add(paramName(x.value as AstNode));
    else fromRequest.add(paramName(id));
  });
  walkAst(p.ast, (n) => {
    if (n.type === 'CallExpression') {
      const callee = nodeText(p.code, n.callee as AstNode);
      const [first, second, third] = args(n);
      if (/^(?:jwt|jsonwebtoken)\.sign$/i.test(callee) && first && second && (!third || /Function/.test(third.type))) {
        const payload = first.type === 'Identifier' ? objects.get(String(first.name)) : first.type === 'ObjectExpression' ? nodeText(p.code, first) : undefined;
        if (payload !== undefined && !/\bexp\b|\.\.\./.test(payload)) report(p, 'BE-JWT-NO-EXPIRY', n, out);
      }
      if ((/^(?:md5|sha1)$/i.test(callee) && first && /passw|\bpwd\b/i.test(nodeText(p.code, first))) ||
        (/createHash\(\s*['"](?:md5|sha-?1)['"]\s*\)\.update$/i.test(callee) && first && /passw|\bpwd\b/i.test(nodeText(p.code, first)))) {
        report(p, 'BE-WEAK-PASSWORD-HASH', n, out);
      }
      const method = getMemberName(n.callee as AstNode) ?? '';
      if (!project.hashes && /^(?:create|insert|insertOne|insertMany|save|register)$/.test(method) && first?.type === 'ObjectExpression') storedPassword(first);
    }
    if (!project.hashes && n.type === 'NewExpression' && /^[A-Z]/.test(nodeText(p.code, n.callee as AstNode)) && args(n)[0]?.type === 'ObjectExpression') storedPassword(args(n)[0]);
    if (!project.regenerates && isFunction(n) && /\b(?:req|request)\.body\b[\s\S]*passw|passw[\s\S]*\b(?:req|request)\.body\b/i.test(nodeText(p.code, n))) {
      walkAst(n.body as AstNode, (a) => {
        if (a.type === 'AssignmentExpression' && /^(?:req|request)\.session\.(?:user\w*|account\w*|authenticated|logged_?[Ii]n|isAuthenticated)$/.test(nodeText(p.code, a.left as AstNode)) && !/^(?:null|undefined|false)$/.test(nodeText(p.code, a.right as AstNode))) {
          report(p, 'BE-SESSION-FIXATION', a, out);
        }
      });
    }
  });
  function storedPassword(object: AstNode) {
    for (const x of (object.properties as AstNode[]) ?? []) {
      if (x.type !== 'ObjectProperty' || !/^(?:password|passwd|pwd)$/i.test(keyName(x))) continue;
      const value = x.value as AstNode;
      if (/^(?:req|request|ctx\.request)\.body\./.test(nodeText(p.code, value)) || (value.type === 'Identifier' && fromRequest.has(String(value.name)))) report(p, 'BE-CLEARTEXT-PASSWORD', x, out);
    }
  }
}

/** Cookies written by hand, and session middleware that never marks its cookie Secure. */
function cookieSettings(p: Parsed, out: RawDetection[]) {
  const sessionName = /\b(\w+)\s*(?:=\s*require\(\s*|from\s+)['"](?:express-session|cookie-session|client-sessions)['"]/.exec(p.code)?.[1];
  const objects = new Map<string, string>();
  walkAst(p.ast, (n) => {
    if (n.type === 'VariableDeclarator' && (n.init as AstNode | undefined)?.type === 'ObjectExpression') objects.set(paramName(n.id as AstNode), nodeText(p.code, n.init as AstNode));
  });
  walkAst(p.ast, (n) => {
    if (n.type !== 'CallExpression') return;
    const callee = nodeText(p.code, n.callee as AstNode);
    const [first, second] = args(n);
    if (sessionName && callee === sessionName && first?.type === 'ObjectExpression') {
      const options = nodeText(p.code, first).replace(/\bcookie\s*:\s*(\w+)/g, (all, name: string) => objects.get(name) ?? all);
      // A cookie object built elsewhere cannot be judged here.
      if (!/\bsecure\b|\.\.\.|\bcookie\s*(?::\s*\w|,|\})(?!\s*\{)/.test(options)) report(p, 'BE-INSECURE-COOKIE', n, out);
    }
    if (/\.(?:setHeader|header|set)$/.test(callee) && first && /^set-cookie$/i.test(getStringValue(first) ?? '') && second) {
      const value = nodeText(p.code, second);
      if (/^[`'"](?:token|session|sid|auth|jwt)\w*=(?!;)/i.test(value) && !/httponly/i.test(value)) report(p, 'BE-INSECURE-COOKIE', n, out);
    }
  });
}

// --- Templates ---

const DOM_SOURCE = /\blocation\.(?:hash|search|href|pathname)\b|\bdocument\.(?:URL|documentURI|referrer)\b|\bURLSearchParams\b|\bevent\.data\b/;
const SANITIZED = /sanitiz|purify|escape|encode(?:URI|HTML)|htmlentities/i;
const LITERAL = /^(?:StringLiteral|NumericLiteral|BooleanLiteral|NullLiteral)$/;

/** The non-literal operands of a concatenation, template or conditional, and the literal text around them. */
function markupParts(n: AstNode, values: AstNode[], text: string[]) {
  if (n.type === 'StringLiteral') text.push(String(n.value));
  else if (n.type === 'TemplateLiteral') {
    for (const q of (n.quasis as AstNode[]) ?? []) text.push(String((q.value as unknown as { raw: string }).raw));
    for (const e of (n.expressions as AstNode[]) ?? []) markupParts(e, values, text);
  } else if (n.type === 'BinaryExpression' && n.operator === '+') {
    markupParts(n.left as AstNode, values, text);
    markupParts(n.right as AstNode, values, text);
  } else if (n.type === 'ConditionalExpression') {
    markupParts(n.consequent as AstNode, values, text);
    markupParts(n.alternate as AstNode, values, text);
  } else if (n.type === 'LogicalExpression') {
    markupParts(n.left as AstNode, values, text);
    markupParts(n.right as AstNode, values, text);
  } else if (!LITERAL.test(n.type)) values.push(n);
}

/** HTML assembled around a value that is neither encoded nor a number. */
function isDynamicMarkup(code: string, n: AstNode): boolean {
  const values: AstNode[] = [];
  const text: string[] = [];
  markupParts(n, values, text);
  return /<\/?[a-z][\w-]*[\s>\/]/i.test(text.join(' ')) && values.some((v) => {
    const source = nodeText(code, v);
    return !SANITIZED.test(source) && !/\.length\b|^(?:Number|parseInt|parseFloat|Math\.\w+)\b/.test(source);
  });
}

function templateDetections(file: IngestedFile, path: string, nunjucks: boolean): RawDetection[] {
  const out: RawDetection[] = [];
  const lineAt = (index: number) => file.content.slice(0, index).split('\n').length;
  if (path.endsWith('.svelte') || path.endsWith('.vue')) {
    // Names the script assigns from a sanitizer: `$: safe = DOMPurify.sanitize(x)`.
    const clean = new Set([...file.content.matchAll(/(?:\b(?:const|let|var)\s+|\$:\s*)(\w+)\s*=[^;\n]*(?:sanitiz|purify|escape)/gi)].map((m) => m[1]));
    for (const m of file.content.matchAll(path.endsWith('.vue') ? /\bv-html\s*=\s*"([^"]+)"/g : /\{@html\s+([^}]+)\}/g)) {
      const expr = m[1].trim();
      if (/^(?:'[^']*'|"[^"]*")$/.test(expr) || SANITIZED.test(expr) || clean.has(expr.replace(/\.value$/, ''))) continue;
      report({ file, path, ast: { type: 'File' }, code: file.content }, 'FE-RAW-HTML-TEMPLATE', { type: 'File' }, out, lineAt(m.index));
    }
    return out;
  }
  // .html views rendered by EJS use the same raw-output tag.
  const flag = (index: number) => report({ file, path, ast: { type: 'File' }, code: file.content }, 'FE-RAW-HTML-TEMPLATE', { type: 'File' }, out, lineAt(index));
  if (/\.(?:pug|jade)$/.test(path)) {
    // `p!= value` and `!{value}` are Pug's unescaped forms.
    for (const m of file.content.matchAll(/^[ \t]*(?:[\w#.-]+(?:\([^)\n]*\))?)?!=[ \t]*(.+)$|!\{([^}\n]+)\}/gm)) {
      const expr = (m[1] ?? m[2]).replace(/'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"/g, '');
      // As in the EJS rule, serialisation is not judged.
      // Inside a script, `var x = !{json}` and `script !{json}` embed data serialised elsewhere.
      const before = file.content.slice(file.content.lastIndexOf('\n', m.index) + 1, m.index);
      if (m[2] && /=\s*$|^\s*script\b/.test(before)) continue;
      if (/[A-Za-z_$]/.test(expr) && !SANITIZED.test(expr) && !/^\s*JSON\.stringify\(/.test(expr)) flag(m.index);
    }
    return out;
  }
  // Tornado's `{% raw value %}` writes unescaped; a call such as `xsrf_form_html()` is the framework's own markup.
  for (const m of file.content.matchAll(/\{%\s*raw\s+[A-Za-z_][\w.]*\s*%\}/g)) flag(m.index);
  if (!/mail/i.test(path)) {
    for (const m of file.content.matchAll(/\{%\s*autoescape\s+(?:off|false|False)\s*%\}([\s\S]*?)\{%\s*endautoescape\s*%\}/g)) {
      if (/\{\{|\{%\s*block\b/.test(m[1])) flag(m.index);
    }
  }
  if (!path.endsWith('.ejs') && file.content.includes('<%-')) out.push(...findEjsUnescapedOutput(file));
  if (nunjucks) {
    for (const m of file.content.matchAll(/\{\{[^{}]*\|\s*safe\b[^{}]*\}\}/g)) {
      if (!SANITIZED.test(m[0]) && !/\b(?:tojson|dump)\b|^\{\{\s*['"]/.test(m[0])) report({ file, path, ast: { type: 'File' }, code: file.content }, 'FE-RAW-HTML-TEMPLATE', { type: 'File' }, out, lineAt(m.index));
    }
  }
  for (const m of file.content.matchAll(/<script\b(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)) {
    if (!DOM_SOURCE.test(m[1]) && !/innerHTML|outerHTML|\.(?:append|prepend|html|after|before)\s*\(|document\.write/.test(m[1])) continue;
    // Server template tags inside the script are not JavaScript; keep the line numbers.
    const script = m[1].replace(/\{\{[\s\S]*?\}\}|\{%[\s\S]*?%\}|<%[\s\S]*?%>/g, (tag) => `0${'\n'.repeat(tag.split('\n').length - 1)}`);
    const ast = parseSourceAst(script, `${path}.js`);
    if (!ast) continue;
    const offset = lineAt(m.index + m[0].indexOf(m[1])) - 1;
    const tainted = new Set<string>();
    const isTainted = (text: string) => !SANITIZED.test(text) && (DOM_SOURCE.test(text) || [...tainted].some((v) => new RegExp(`(?<![\\w.$])${v}(?![\\w$])`).test(text)));
    walkAst(ast, (n) => {
      if (n.type === 'VariableDeclarator' && /^\w+$/.test(paramName(n.id as AstNode)) && isTainted(nodeText(script, n.init as AstNode))) {
        tainted.add(paramName(n.id as AstNode));
      }
      const inner = n.type === 'AssignmentExpression' && /^(?:innerHTML|outerHTML)$/.test(getMemberName(n.left as AstNode) ?? '') ? [n.right as AstNode]
        : n.type === 'CallExpression' && /^document\.write(?:ln)?$/.test(nodeText(script, n.callee as AstNode)) ? args(n)
          : null;
      // jQuery parses a string given to these as HTML.
      const inserted = n.type === 'CallExpression' && /^(?:append|prepend|html|after|before)$/.test(getMemberName(n.callee as AstNode) ?? '') ? args(n) : [];
      // Navigating to a URL taken whole from the page address runs a `javascript:` URL.
      const navigates = n.type === 'AssignmentExpression' && /^(?:(?:window|document|self|top)\.)?location(?:\.href)?$/.test(nodeText(script, n.left as AstNode))
        && !/^(?:StringLiteral|TemplateLiteral|BinaryExpression)$/.test((n.right as AstNode).type) && isTainted(nodeText(script, n.right as AstNode))
        && !/\blocation\.(?:href|pathname)\b/.test(nodeText(script, n.right as AstNode));
      if (navigates || (inner && isTainted(inner.map((a) => nodeText(script, a)).join(' '))) || [...(inner ?? []), ...inserted].some((a) => isDynamicMarkup(script, a))) report({ file, path, ast, code: m[1] }, 'FE-RAW-HTML-TEMPLATE', n, out, offset + nodeLine(n));
    });
  }
  return out;
}

/** `$sce.trustAsHtml(value)` turns Angular's sanitizer off, and a project component that assigns a prop to `innerHTML` is raw HTML wherever it is used. */
function rawHtmlEscapes(files: Parsed[], out: RawDetection[]) {
  const components = new Map<string, string>();
  for (const p of files) {
    if (!/innerHTML|createContextualFragment|dangerouslySetInnerHTML/.test(p.code)) continue;
    walkAst(p.ast, (n) => {
      const fn = n.type === 'VariableDeclarator' ? (n.init as AstNode | undefined) : n.type === 'FunctionDeclaration' ? n : undefined;
      const name = paramName(n.id as AstNode);
      if (!/^[A-Z]/.test(name) || !fn || !isFunction(fn)) return;
      const first = (fn.params as AstNode[])[0];
      if (first?.type !== 'ObjectPattern') return;
      const body = nodeText(p.code, fn.body as AstNode);
      for (const prop of (first.properties as AstNode[]) ?? []) {
        const key = prop.type === 'ObjectProperty' ? keyName(prop) : '';
        if (key && new RegExp(`(?:\\.innerHTML\\s*=\\s*|createContextualFragment\\(\\s*|__html\\s*:\\s*)${key}\\b`).test(body)) components.set(name, key);
      }
    });
  }
  const raw = (p: Parsed, value: AstNode | undefined) => !!value && !LITERAL.test(value.type) && !SANITIZED.test(nodeText(p.code, value))
    && !(value.type === 'TemplateLiteral' && !(value.expressions as AstNode[]).length);
  for (const p of files) {
    walkAst(p.ast, (n) => {
      if (n.type === 'CallExpression' && getMemberName(n.callee as AstNode) === 'trustAsHtml' && raw(p, args(n)[0])) report(p, 'FE-RAW-HTML-TEMPLATE', n, out);
      if (n.type !== 'JSXOpeningElement') return;
      const prop = components.get(String((n.name as AstNode).name ?? ''));
      if (!prop) return;
      for (const a of (n.attributes as AstNode[]) ?? []) {
        if (a.type === 'JSXAttribute' && (a.name as AstNode).name === prop && (a.value as AstNode | undefined)?.type === 'JSXExpressionContainer'
          && raw(p, (a.value as AstNode).expression as AstNode)) report(p, 'FE-RAW-HTML-TEMPLATE', a, out);
      }
    });
  }
}

export function runJsSecurityRules(files: IngestedFile[], checks: { backend: boolean; frontend: boolean }): RawDetection[] {
  const out: RawDetection[] = [];
  const parsed: Parsed[] = [];
  // `|safe` in a project without Python is Nunjucks or Swig; Python templates have their own rules.
  const nunjucks = !files.some((f) => f.path.endsWith('.py'));
  for (const file of files) {
    const path = file.path.replace(/\\/g, '/');
    if (TEST_PATH.test(path)) continue;
    if (checks.frontend && /\.(?:svelte|vue|html?|ejs|pug|jade)$/i.test(path)) out.push(...templateDetections(file, path, nunjucks));
    if (!JS_FILE.test(path) || file.content.split('\n').some((l) => l.length > 5000)) continue;
    const ast = parseSourceAst(file.content, file.path);
    if (ast) parsed.push({ file, path, ast, code: file.content });
  }
  if (checks.frontend) rawHtmlEscapes(parsed, out);
  if (parsed.length === 0 || !checks.backend) return out;
  missingAuthorization(parsed, collectDeclarations(parsed), out);
  unguardedControllers(parsed, out);
  const project = {
    regenerates: parsed.some((p) => /\.regenerate\s*\(|\bpassport\b/.test(p.code)),
    hashes: parsed.some((p) => /bcrypt|argon2|scrypt|pbkdf2|createHmac|createHash|\bmd5\b|\bsha(?:1|256|512)\b|hashPassword|passport-local-mongoose|\.pre\(\s*['"]save|BeforeInsert/i.test(p.code)),
  };
  for (const p of parsed) {
    accountRules(p, out, project);
    cookieSettings(p, out);
    unguardedResolvers(p, out);
    massAssignment(p, out);
    logging(p, out);
    exposure(p, out);
    passwordInQuery(p, out);
    jwtOptions(p, out);
    handDecodedJwt(p, out);
    requestRegExp(p, out);
  }
  return out;
}
