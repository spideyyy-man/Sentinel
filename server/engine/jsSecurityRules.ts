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
const SENSITIVE_NAME = /^(?:password|passwd|pwd|passwordHash|password_hash|secret|clientSecret|token|accessToken|refreshToken|authToken|apiKey|api_key|authorization|cardNumber|creditCard|creditCardNumber|cvv|ssn|privateKey)$/i;
const LOG_CALL = /^(?:console|logger|log|winston|pino|bunyan|fastify\.log|req\.log)\.(?:log|info|warn|warning|error|debug|trace|fatal|verbose)$/;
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
        if (m.type !== 'ClassMethod' || PUBLIC_PATH.test(keyName(m))) continue;
        const found = names(m);
        const route = found.find((d) => /^(?:Post|Put|Patch|Delete)$/.test(d.name));
        if (route && !found.some((d) => /^(?:UseGuards|Public|Roles|Auth\w*)$/.test(d.name))) report(p, 'BE-MISSING-AUTHZ', route.node, out);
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
    if (n.type === 'FunctionDeclaration' && ((n.body as AstNode).body as AstNode[]).some((s) => s.type === 'ReturnStatement' && carries(s.argument as AstNode))) {
      names.add(`${paramName(n.id as AstNode)}()`);
    }
  });
  return names;
}

/** Sensitive values named inside an expression that is actually evaluated into the output. */
function namesSensitiveValue(p: Parsed, n: AstNode, held: Set<string>): boolean {
  if (n.type === 'Identifier') return SENSITIVE_NAME.test(String(n.name)) || held.has(String(n.name));
  if (n.type === 'CallExpression' && held.has(`${nodeText(p.code, n.callee as AstNode)}()`)) return true;
  if (n.type === 'MemberExpression' || n.type === 'OptionalMemberExpression') {
    if (/^process\.env\.\w*(?:PASSWORD|SECRET|TOKEN|PRIVATE_KEY|API_KEY)$/.test(nodeText(p.code, n))) return true;
    return SENSITIVE_NAME.test(getMemberName(n) ?? '') || /^(?:req|request)\.(?:body|headers)$/.test(nodeText(p.code, n));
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
  walkAst(p.ast, (n) => {
    if (n.type !== 'CallExpression' || !LOG_CALL.test(nodeText(p.code, n.callee as AstNode))) return;
    const list = args(n);
    if (list.some((a) => namesSensitiveValue(p, a, held))) report(p, 'BE-SENSITIVE-LOG', n, out);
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
  const names = new Set<string>();
  if (/select\s*:\s*false|toJSON\s*[(:=]|delete\s+\w+(?:\.\w+)*\.password|\.password\s*=\s*undefined/.test(p.code)) return names;
  const loads = /\b(?:User|Users|Account|Member|Admin|UserModel|db\.user|prisma\.user)\w*\.(?:findOne|findById|findByPk|findUnique|findFirst)\s*\(/;
  const projected = /\.select\s*\(|\battributes\b|\bprojection\b|\bselect\s*:|-password/;
  walkAst(p.ast, (n) => {
    if (n.type === 'VariableDeclarator') {
      const text = nodeText(p.code, n.init as AstNode);
      if (paramName(n.id as AstNode) && loads.test(text) && !projected.test(text)) names.add(paramName(n.id as AstNode));
    }
    if (n.type === 'CallExpression') {
      const text = nodeText(p.code, n.callee as AstNode);
      const callback = args(n).find((a) => isFunction(a));
      if (callback && loads.test(`${text}(`) && !projected.test(nodeText(p.code, n))) {
        const record = paramName(((callback.params as AstNode[]) ?? [])[1]);
        if (record) names.add(record);
      }
    }
  });
  return names;
}

function exposure(p: Parsed, out: RawDetection[]) {
  const records = fullUserRecords(p);
  walkAst(p.ast, (n) => {
    const body = responseBody(p, n);
    if (!body) return;
    const text = nodeText(p.code, body);
    // Layer 2 already reports `{ error: err }` and `err.stack` passed to res.json().
    const alreadyReported = getMemberName(n.callee as AstNode) === 'json' && /\b(?:err|error)\.stack\b|\{\s*(?:error|err)\s*:\s*(?:err|error)\s*\}/.test(text);
    if (!alreadyReported && isRawError(p, body)) report(p, 'BE-ERROR-EXPOSURE', n, out);
    const values = body.type === 'ObjectExpression' ? ((body.properties as AstNode[]) ?? []).map((x) => (x.type === 'SpreadElement' ? x.argument : x.value) as AstNode) : [body];
    if (values.some((v) => nodeText(p.code, v) === 'process.env')) report(p, 'BE-ENV-EXPOSURE', n, out);
    const leaksField = body.type === 'ObjectExpression' && ((body.properties as AstNode[]) ?? []).some((x) =>
      x.type === 'ObjectProperty' && /^(?:password|passwordHash|password_hash)$/i.test(keyName(x)) && /MemberExpression|Identifier/.test((x.value as AstNode).type));
    if (leaksField || values.some((v) => v.type === 'Identifier' && records.has(String(v.name)))) report(p, 'BE-USER-RECORD-EXPOSURE', n, out);
  });
}

function jwtOptions(p: Parsed, out: RawDetection[]) {
  const objects = new Map<string, string>();
  walkAst(p.ast, (n) => {
    if (n.type === 'VariableDeclarator' && (n.init as AstNode | undefined)?.type === 'ObjectExpression') {
      objects.set(paramName(n.id as AstNode), nodeText(p.code, n.init as AstNode));
    }
  });
  // `process.env.JWT_SECRET || 'changeme'` signs with a public value whenever the variable is unset.
  const fallback = /^process\.env\.\w+\s*(?:\|\||\?\?)\s*(['"`])[^'"`$]+\1$/;
  const weakKeys = new Set<string>();
  walkAst(p.ast, (n) => {
    if (n.type === 'VariableDeclarator' && n.init && fallback.test(nodeText(p.code, n.init as AstNode))) weakKeys.add(paramName(n.id as AstNode));
  });
  walkAst(p.ast, (n) => {
    if (n.type !== 'CallExpression' || !/^(?:jwt|jsonwebtoken)\.(?:sign|verify)$/i.test(nodeText(p.code, n.callee as AstNode))) return;
    const key = args(n)[1];
    if (key && (fallback.test(nodeText(p.code, key)) || (key.type === 'Identifier' && weakKeys.has(String(key.name))))) report(p, 'BE-JWT-FALLBACK-SECRET', n, out);
  });
  walkAst(p.ast, (n) => {
    if (n.type !== 'CallExpression' || !/^(?:jwt|jsonwebtoken)\.verify$/i.test(nodeText(p.code, n.callee as AstNode))) return;
    const options = args(n)[2];
    if (!options) return;
    const held = options.type === 'Identifier' ? objects.get(String(options.name)) : undefined;
    const text = held ?? nodeText(p.code, options);
    // An inline "none" list is reported by the Layer 2 algorithm rule; a variable is only visible here.
    if (/ignoreExpiration\s*:\s*true/.test(text) || (held && /algorithms\s*:\s*\[[^\]]*["'`]none["'`]/i.test(held)) || /algorithms\s*:\s*\[?[^\]}]*\b(?:header|decoded)[\w?]*\??\.alg\b/.test(text)) {
      report(p, 'BE-JWT-WEAK-OPTIONS', n, out);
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

// --- Templates ---

const DOM_SOURCE = /\blocation\.(?:hash|search|href|pathname)\b|\bdocument\.(?:URL|documentURI|referrer)\b|\bURLSearchParams\b|\bevent\.data\b/;
const SANITIZED = /sanitiz|purify|escape|encodeURI/i;

function templateDetections(file: IngestedFile, path: string): RawDetection[] {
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
  if (!path.endsWith('.ejs') && file.content.includes('<%-')) out.push(...findEjsUnescapedOutput(file));
  for (const m of file.content.matchAll(/<script\b(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)) {
    if (!DOM_SOURCE.test(m[1])) continue;
    const ast = parseSourceAst(m[1], `${path}.js`);
    if (!ast) continue;
    const offset = lineAt(m.index + m[0].indexOf(m[1])) - 1;
    const tainted = new Set<string>();
    const isTainted = (text: string) => !SANITIZED.test(text) && (DOM_SOURCE.test(text) || [...tainted].some((v) => new RegExp(`(?<![\\w.$])${v}(?![\\w$])`).test(text)));
    walkAst(ast, (n) => {
      if (n.type === 'VariableDeclarator' && /^\w+$/.test(paramName(n.id as AstNode)) && isTainted(nodeText(m[1], n.init as AstNode))) {
        tainted.add(paramName(n.id as AstNode));
      }
      const sink = n.type === 'AssignmentExpression' && /^(?:innerHTML|outerHTML)$/.test(getMemberName(n.left as AstNode) ?? '') ? nodeText(m[1], n.right as AstNode)
        : n.type === 'CallExpression' && /^document\.write(?:ln)?$/.test(nodeText(m[1], n.callee as AstNode)) ? args(n).map((a) => nodeText(m[1], a)).join(' ')
          : null;
      if (sink !== null && isTainted(sink)) report({ file, path, ast, code: m[1] }, 'FE-RAW-HTML-TEMPLATE', n, out, offset + nodeLine(n));
    });
  }
  return out;
}

export function runJsSecurityRules(files: IngestedFile[], checks: { backend: boolean; frontend: boolean }): RawDetection[] {
  const out: RawDetection[] = [];
  const parsed: Parsed[] = [];
  for (const file of files) {
    const path = file.path.replace(/\\/g, '/');
    if (TEST_PATH.test(path)) continue;
    if (checks.frontend && /\.(?:svelte|vue|html?|ejs)$/i.test(path)) out.push(...templateDetections(file, path));
    if (!checks.backend || !JS_FILE.test(path) || file.content.split('\n').some((l) => l.length > 5000)) continue;
    const ast = parseSourceAst(file.content, file.path);
    if (ast) parsed.push({ file, path, ast, code: file.content });
  }
  if (parsed.length === 0) return out;
  missingAuthorization(parsed, collectDeclarations(parsed), out);
  unguardedControllers(parsed, out);
  for (const p of parsed) {
    unguardedResolvers(p, out);
    massAssignment(p, out);
    logging(p, out);
    exposure(p, out);
    jwtOptions(p, out);
    handDecodedJwt(p, out);
    requestRegExp(p, out);
  }
  return out;
}
