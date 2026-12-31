/**
 * JS/TS rules that need the whole project (authorization, bearer routes) or a template file:
 * missing authorization, information exposure, mass assignment, sensitive logging, weak JWT options,
 * request-built regular expressions, and raw HTML in Svelte / HTML templates.
 */
import type { IngestedFile } from '../../shared/types';
import { getMemberName, getStringValue, nodeLine, nodeText, parseSourceAst, walkAst, type AstNode } from './astParser';
import { backtracksExponentially } from './layer3SourceToSink';
import { findEjsUnescapedOutput } from './ejsTemplateRules';
import { EjsOrigins } from './ejsValueOrigins';
import { browserTrust, logoutKeepsSession, sessionCookieIsSameSite } from './jsBrowserTrust';
import { htmlOutputRules, inlineWindowMessages, jsonInScript, viewLocals, windowMessages } from './htmlOutputRules';
import { buildCodeEvidence } from './evidenceHelper';
import { clientSays } from './jsClientSays';
import { extendedFinding, isInSignOut, type ExtendedRuleId } from './extendedRules';
import { MarkupSafety, withoutServerTags } from './jsMarkupSafety';
import { accountRecordLeaks, forwardedAccounts } from './jsUserRecords';
import { accountFlows, uncommented } from './jsAccountFlows';
import { commonSlips } from './jsCommonSlips';
import { callerIdentity } from './jsCallerIdentity';
import { answerHelpers, graphqlSecrets, isWholeSettings, leaks, logHelpers, openInspector, passedOn, settingsHoldSecrets, type Passes } from './jsLeaks';
import { isNotShipped } from './filePurpose';
import type { RawDetection } from './layer1ConfigSecrets';

const ENGINE = 'Layer 2 — JS/TS Security Rules';
const JS_FILE = /\.[cm]?[jt]sx?$/i;

const HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete']);
const AUTH_NAME = /auth|login|logged|signed|session|jwt|token|passport|protect|guard|verify|permission|role|admin|owner|acl|secure|credential|apikey|api_key/i;
const PLUMBING_NAME = /^(?:express\.|bodyParser|cors|helmet|morgan|compression|cookieParser|rateLimit|limiter|multer|upload|validat|sanitiz|json\b|urlencoded|csrf|csurf|logger|asyncHandler|catchAsync)/i;
const PUBLIC_PATH = /login|logout|sign-?in|sign-?up|register|auth|reset|forgot|verify|webhook|callback|contact|subscribe|newsletter|public|health|search/i;
const SELF_CHECK = /\b(?:req|request|ctx|ctx\.state)\??\.(?:user|session|auth)\b|\.authorization\b|['"]authorization['"]|\bjwt\b|isAuthenticated|verifyToken|checkAuth|api[_-]?key/i;
const DB_MUTATION = /\.(?:delete|deleteOne|deleteMany|destroy|remove|update|updateOne|updateMany|findByIdAndDelete|findByIdAndRemove|findByIdAndUpdate|findOneAndUpdate|findOneAndDelete|drop|truncate|deleteTable|createTable|deleteItem|putItem|updateItem|deleteObject|putObject|sendEmail|terminateInstances|runInstances)\s*\(|\bDELETE\s+FROM\b|\bUPDATE\s+[\w"'`.]+\s+SET\b|\bDROP\s+TABLE\b/i;
const DB_ACCESS = /\.(?:find\w*|query|execute|create|insert\w*|save|select|aggregate|scan)\s*\(|\bSELECT\s|\bINSERT\s+INTO\b/i;

const PRIVILEGED_FIELD = /^(?:role|roles|isAdmin|is_admin|admin|permissions|isStaff|isSuperuser|isVerified|balance|credits)$/;
const SENSITIVE_NAME = /^(?:pass|(?:new|old|current|confirm)_?[Pp]assword|\w+_secret|\w+Secret|password|passwd|pwd|passwordHash|password_hash|secret|clientSecret|token|accessToken|refreshToken|authToken|apiKey|api_key|authorization|cardNumber|creditCard|creditCardNumber|cvv|ssn|privateKey)$/i;
const LOG_CALL = /^(?:(?:this\.)?(?:console|logger|log|winston|pino|bunyan|_logger)|fastify\.log|req\.log)\.(?:log|info|warn|warning|error|debug|trace|fatal|verbose)$/;
/** `jwtToken`, `userAuthToken`, `private_key`: the secret is named by the end of the word. Paging and CSRF tokens are not secrets. */
const SECRET_SUFFIX = /(?<!(?:next|page|csrf|xsrf|cancel|cancellation|sync|continuation|device|push)[_-]?)(?:password|passwd|secret|token|api[_-]?key|private[_-]?key)$/i;
const isSensitiveName = (name: string) => SENSITIVE_NAME.test(name) || (!/^(?:is|has|num|max)[A-Z_]/.test(name) && SECRET_SUFFIX.test(name));
const REQUEST_TEXT = /\b(?:req|request|ctx\.request|ctx)\??\.(?:body|query|params)\b/;
const BUILTIN_CONSTRUCTORS = /^(?:Array|ArrayBuffer|Blob|Boolean|Buffer|Date|Error|TypeError|FormData|Headers|Map|Set|WeakMap|Number|Object|Promise|Proxy|RegExp|Request|Response|String|URL|URLSearchParams|Uint8Array|TextEncoder|TextDecoder|File)$/;

export interface Parsed { file: IngestedFile; path: string; ast: AstNode; code: string }
type Fn = { node: AstNode; code: string };

export const args = (n: AstNode) => (n.arguments as AstNode[] | undefined) ?? [];
export const isFunction = (n: AstNode | undefined) => !!n && /Function(?:Expression|Declaration)$|ArrowFunctionExpression|ObjectMethod|ClassMethod/.test(n.type);
export const keyName = (p: AstNode) => String((p.key as AstNode | undefined)?.name ?? getStringValue(p.key as AstNode) ?? '');
const paramName = (p: AstNode | undefined): string => (p?.type === 'Identifier' ? String(p.name) : '');

export function report(p: Parsed, ruleId: ExtendedRuleId, node: AstNode, out: RawDetection[], lineOverride?: number, repeats?: string) {
  const line = lineOverride ?? nodeLine(node);
  out.push({
    ...extendedFinding(ruleId, line),
    engine: ENGINE,
    file: p.file.path,
    line,
    evidence: buildCodeEvidence(p.file, line, ENGINE),
    ...(repeats && { repeats }),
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
  const hasRoleGuard = files.some((p) => /class\s+\w*(?:Admin|Role)\w*Guard\b/.test(p.code));
  for (const p of files) {
    walkAst(p.ast, (n) => {
      if (n.type !== 'ClassDeclaration') return;
      const own = names(n);
      if (!own.some((d) => d.name === 'Controller')) return;
      const segment = (d: { node: AstNode } | undefined) => getStringValue(((d?.node.expression as AstNode | undefined)?.arguments as AstNode[] | undefined)?.[0] as AstNode) ?? '';
      const base = segment(own.find((d) => d.name === 'Controller'));
      const roleGuarded = (found: ReturnType<typeof names>) => found.some((d) => d.name === 'Roles' || /Admin|Role/.test(nodeText(p.code, d.node)));
      const adminArea = hasRoleGuard && /(?:^|\/)admin(?:\/|$)/i.test(base) && !roleGuarded(own);
      if (own.some((d) => d.name === 'UseGuards') && !adminArea) return;
      for (const m of ((n.body as AstNode).body as AstNode[]) ?? []) {
        // Creating your own account is public by definition.
        if (m.type !== 'ClassMethod' || PUBLIC_PATH.test(keyName(m)) || /^(?:create|register)\w*(?:user|account)$/i.test(keyName(m))) continue;
        const found = names(m);
        const route = found.find((d) => /^(?:Post|Put|Patch|Delete)$/.test(d.name));
        const guardedHere = found.some((d) => /^(?:UseGuards|Public|Roles|Auth\w*)$/.test(d.name));
        if (route && !guardedHere) report(p, 'BE-MISSING-AUTHZ', route.node, out);
        // An admin area that asks only who you are, while the project has a guard that asks what you may do.
        const anyRoute = found.find((d) => /^(?:Get|Post|Put|Patch|Delete)$/.test(d.name));
        if (adminArea && anyRoute && found.some((d) => d.name === 'UseGuards') && !roleGuarded(found)) report(p, 'BE-MISSING-AUTHZ', anyRoute.node, out);
        // Reads of operational or bulk account data need a guard as much as writes do.
        const read = found.find((d) => d.name === 'Get');
        if (read && !guardedHere) {
          const path = `/${base}/${segment(read)}`.replace(/\/+/g, '/').replace(/\/$/, '');
          if (/\/(?:admin|config|env|system|debug|internal|exports?|dump|backups?)(?:\/|$)|\/(?:users|accounts|customers)$/i.test(path) ||
              // One person's record, picked by the caller.
              /^\/(?:api\/)?(?:v\d+\/)?(?:users|accounts|customers|orders|invoices|payments)\/(?:[\w-]+\/)?:\w+/i.test(path)) report(p, 'BE-MISSING-AUTHZ', read.node, out);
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
    // `const record = { id, ...req.body }`
    if (n.type === 'VariableDeclarator' && (n.init as AstNode | undefined)?.type === 'ObjectExpression' && isWholeBody(p, n.init as AstNode, names)) names.add(paramName(n.id as AstNode));
    if (n.type !== 'VariableDeclarator' || !/^(?:req|request|ctx\.request)\.body$/.test(nodeText(p.code, n.init as AstNode))) return;
    const id = n.id as AstNode;
    if (paramName(id)) names.add(paramName(id));
    if (id.type !== 'ObjectPattern') return;
    const props = (id.properties as AstNode[]) ?? [];
    const rest = props.find((x) => x.type === 'RestElement');
    if (rest && !props.some((x) => x.type === 'ObjectProperty' && PRIVILEGED_FIELD.test(keyName(x)))) names.add(paramName(rest.argument as AstNode));
  });
  return names;
}

function isWholeBody(p: Parsed, n: AstNode | undefined, aliases: Set<string>): boolean {
  if (!n) return false;
  if (/^(?:req|request|ctx\.request)\.body$/.test(nodeText(p.code, n))) return true;
  if (n.type === 'Identifier') return aliases.has(String(n.name));
  if (n.type === 'TSAsExpression') return isWholeBody(p, n.expression as AstNode, aliases);
  if (n.type === 'ObjectExpression') {
    const props = (n.properties as AstNode[]) ?? [];
    // `{ ...req.body, owner: req.user.id }`: the record stays the caller's own.
    const spread = props.findIndex((x) => x.type === 'SpreadElement');
    if (spread >= 0 && props.slice(spread + 1).some((x) => /owner|user|author|creat|account|tenant|org/i.test(keyName(x)) && /\b(?:req|request|ctx)\b[\w.?]*\.(?:user|session|auth)/.test(nodeText(p.code, x.value as AstNode)))) return false;
    return props.some((x) =>
      x.type === 'SpreadElement' ? isWholeBody(p, x.argument as AstNode, aliases)
        : /^(?:\$set|data)$/.test(keyName(x)) && isWholeBody(p, x.value as AstNode, aliases));
  }
  return false;
}

/** Variables holding a stored record: `const user = await User.findById(id)`. */
function fetchedRecords(p: Parsed) {
  const names = new Set<string>();
  walkAst(p.ast, (n) => {
    if (n.type === 'VariableDeclarator' && n.init && /^(?:await\s+)?[\w.]*(?:[A-Z]\w*|[Rr]epo\w*|[Mm]odel)\.(?:findOne|findById|findByPk|findUnique|findFirst|findOneBy)\(/.test(nodeText(p.code, n.init as AstNode))) {
      names.add(paramName(n.id as AstNode));
    }
  });
  return names;
}

function massAssignment(p: Parsed, out: RawDetection[]) {
  const aliases = bodyAliases(p);
  const records = fetchedRecords(p);
  walkAst(p.ast, (n) => {
    // Fastify route options with a body schema: the framework validates before the handler runs.
    if (n.type === 'CallExpression' && args(n).some((a) => a.type === 'ObjectExpression' && /\bschema\s*:\s*\{[\s\S]*\bbody\s*:/.test(nodeText(p.code, a)))) return false;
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
      if (receiver === 'Object' && method === 'assign' && records.has(paramName(args(n)[0])) && args(n).slice(1).some((a) => aliases.has(paramName(a)))) report(p, 'BE-MASS-ASSIGNMENT', n, out);
      if (method === 'set' && records.has(receiver) && args(n).length === 1 && isWholeBody(p, args(n)[0], aliases)) report(p, 'BE-MASS-ASSIGNMENT', n, out);
      if (method === 'push' && /(?:users|accounts|members|customers)$/i.test(receiver) && isWholeBody(p, args(n)[0], aliases)) report(p, 'BE-MASS-ASSIGNMENT', n, out);
      if (!/^(?:[\w$]+\.)*(?:[A-Z]\w*|\w*(?:[Mm]odel|[Cc]ollection|[Rr]epo|[Dd]b|prisma)\w*)(?:\.\w+|\([^()]*\))*$/.test(receiver)) return;
      const creates = /^(?:create|insert|insertOne|insertMany|bulkCreate|build)$/.test(method) && receiver !== 'Object';
      // An update handed to a controller names its record apart; which fields it takes is decided there.
      const updates = !/Controller$/.test(receiver) && /^(?:update|updateOne|updateMany|findByIdAndUpdate|findOneAndUpdate|findByPkAndUpdate|upsert)$/.test(method);
      if ((creates && isWholeBody(p, args(n)[0], aliases)) || (updates && args(n).some((a) => isWholeBody(p, a, aliases)))) {
        report(p, 'BE-MASS-ASSIGNMENT', n, out);
      }
    }
    // `for (const [k, v] of form.entries()) fields[k] = v` and then `UPDATE users SET ${fields}`
    if (n.type === 'ForOfStatement') {
      const loop = /^for\s*\(\s*(?:const|let|var)\s*\[\s*(\w+)\s*,\s*\w+\s*\]\s+of\s+(?:Object\.entries\(\s*([\w.]+)\s*\)|([\w.]+)\.entries\(\s*\))/.exec(nodeText(p.code, n));
      const from = loop?.[2] ?? loop?.[3];
      const sent = !!from && (/^(?:req|request)\.body$/.test(from) || aliases.has(from) || new RegExp(`\\b${from.replace(/\W/g, '\\$&')}\\s*=\\s*await\\s+(?:req|request|event\\.request)\\.(?:formData|json)\\(`).test(p.code));
      const text = nodeText(p.code, n.body as AstNode);
      if (sent && new RegExp(`\\w\\[\\s*${loop![1]}\\s*\\]\\s*=(?!=)`).test(text) && !/\.(?:includes|has|test|indexOf|hasOwnProperty)\(|\bin\b|\bhasOwn\(/.test(text) && /\bUPDATE\s+\S+\s+SET\s+\$\{/.test(p.code.slice(n.end!, n.end! + 1500))) report(p, 'BE-MASS-ASSIGNMENT', n, out);
    }
    // `for (const k in req.body) user[k] = req.body[k]`, `for (const [k, v] of Object.entries(body)) record[k] = v`
    if (n.type === 'AssignmentExpression' && (n.left as AstNode).computed && ((n.left as AstNode).property as AstNode)?.type === 'Identifier') {
      const target = nodeText(p.code, (n.left as AstNode).object as AstNode);
      const key = String(((n.left as AstNode).property as AstNode).name);
      const value = nodeText(p.code, n.right as AstNode);
      const before = p.code.slice(Math.max(0, n.start! - 900), n.start!);
      const pair = new RegExp(`\\[\\s*${key}\\s*,\\s*${value.replace(/\W/g, '\\$&')}\\s*\\][^;{]*Object\\.entries\\(\\s*([\\w.]+)`).exec(before)?.[1] ?? (value.endsWith(`[${key}]`) ? value.slice(0, -key.length - 2) : '');
      const whole = (name: string) => /^(?:req|request)\.body$/.test(name) || aliases.has(name) || (/^\w+$/.test(name) && new RegExp(`\\b${name}\\s*(?::[^=\\n]+)?=\\s*\\(?(?:req|request|ctx\\.request)\\.body\\b(?!\\??[.[])`).test(before));
      const picked = /^\w+$/.test(pair) ? new RegExp(`\\b${pair}\\s*=\\s*[^;\\n]*?\\?\\s*(\\w[\\w.]*)\\s*:`).exec(before)?.[1] ?? '' : '';
      const stored = records.has(target) || (/^\w+$/.test(target) && new RegExp(`\\b${target}\\s*(?::[^=\\n]+)?=\\s*(?:await\\s+)?(?:[\\w.]+\\.(?:find\\w*|get)\\(|[A-Za-z]\\w*\\[)`).test(p.code));
      if (stored && (whole(pair) || whole(picked)) && !/allow|permitted|whitelist|\.(?:includes|every|has|indexOf)\(|\bin\s+[a-z]*(?:fields|schema)|role|admin/i.test(uncommented(before).split(/\n\s*(?:app|router)\.\w+\(/).pop()!)) report(p, 'BE-MASS-ASSIGNMENT', n, out);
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
  // `params` in another function is another value, so a name counts only inside the function that filled it.
  const names: { name: string; scope: AstNode }[] = [];
  const functions: AstNode[] = [];
  walkAst(p.ast, (n) => {
    if (isFunction(n)) functions.push(n);
  });
  const add = (name: string, at: AstNode, scope = functions.filter((f) => f.start! <= at.start! && f.end! >= at.end!).pop() ?? p.ast) => names.push({ name, scope });
  const carries = (n: AstNode | undefined) => n?.type === 'ObjectExpression' && ((n.properties as AstNode[]) ?? []).some((x) =>
    x.type === 'ObjectProperty' && SENSITIVE_NAME.test(keyName(x)) && /MemberExpression|Identifier|LogicalExpression/.test((x.value as AstNode).type));
  /** Bound values of a statement (`[password, id]`), and links with the token in them. */
  const holds = (n: AstNode | undefined) => {
    if (n?.type === 'ArrayExpression') return ((n.elements as (AstNode | null)[]) ?? []).some((e) => !!e && /MemberExpression|Identifier/.test(e.type) && SENSITIVE_NAME.test(getMemberName(e) ?? paramName(e)));
    if (n?.type !== 'TemplateLiteral') return false;
    const text = (n.quasis as AstNode[]).map((q) => String((q.value as unknown as { raw: string }).raw));
    return ((n.expressions as AstNode[]) ?? []).some((e, i) => /[?&](?:\w*token|password|secret|api_?key)=$/i.test(text[i]) && isSensitiveName(getMemberName(e) ?? paramName(e)));
  };
  walkAst(p.ast, (n) => {
    // `data.body = req.body`
    if (n.type === 'AssignmentExpression' && (n.left as AstNode).type === 'MemberExpression' && /^(?:req|request)\.body$/.test(nodeText(p.code, n.right as AstNode)) && ((n.left as AstNode).object as AstNode).type === 'Identifier') add(paramName((n.left as AstNode).object as AstNode), n);
    if (n.type === 'VariableDeclarator' && (carries(n.init as AstNode) || holds(n.init as AstNode))) add(paramName(n.id as AstNode), n);
    // `update.password = req.body.password` fills the object one field at a time.
    if (n.type === 'AssignmentExpression' && /MemberExpression|Identifier/.test((n.right as AstNode).type) && SENSITIVE_NAME.test(getMemberName(n.left as AstNode) ?? '')) {
      const target = paramName((n.left as AstNode).object as AstNode);
      if (target && !/^(?:req|request|process|config|module|exports)$/.test(target) && nodeText(p.code, n.right as AstNode) !== 'undefined') add(target, n);
    }
    if (n.type === 'FunctionDeclaration' && ((n.body as AstNode).body as AstNode[]).some((s) => s.type === 'ReturnStatement' && carries(s.argument as AstNode))) {
      add(`${paramName(n.id as AstNode)}()`, n, p.ast);
    }
  });
  return (name: string, at: AstNode) => names.some((h) => h.name === name && h.scope.start! <= at.start! && h.scope.end! >= at.end!);
}

/** Sensitive values named inside an expression that is actually evaluated into the output. */
function namesSensitiveValue(p: Parsed, n: AstNode, held: ReturnType<typeof secretHolders>): boolean {
  if (n.type === 'Identifier') return isSensitiveName(String(n.name)) || held(String(n.name), n);
  if (n.type === 'CallExpression' && held(`${nodeText(p.code, n.callee as AstNode)}()`, n)) return true;
  if (n.type === 'MemberExpression' || n.type === 'OptionalMemberExpression') {
    const member = getMemberName(n) ?? getStringValue(n.property as AstNode) ?? '';
    // A whole session holds the identity and whatever tokens were put in it.
    return isSensitiveName(member) || /^(?:(?:req|request|ctx)\.(?:body|headers|cookies|session)|process\.env(?:\.(?:\w+_)?PIN)?)$/.test(nodeText(p.code, n));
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

/** `'headers = ' + req.headers` prints `headers = [object Object]`. A body may be a text, so it stays. */
function joinsObjects(p: Parsed, n: AstNode): boolean {
  if (n.type === 'BinaryExpression' && n.operator === '+') return joinsObjects(p, n.left as AstNode) && joinsObjects(p, n.right as AstNode);
  if (n.type === 'StringLiteral') return true;
  if (n.type !== 'Identifier') return /^(?:req|request)\.(?:headers|cookies|session)$/.test(nodeText(p.code, n));
  const name = String(n.name).replace(/\$/g, '\\$');
  return new RegExp(`\\b(?:const|let|var)\\s+${name}\\s*=\\s*\\{`).test(p.code) && (p.code.replace(/(['"`])(?:\\.|(?!\1)[^\\\n])*\1/g, '').match(new RegExp(`(?<![\\w.$])${name}\\s*=(?!=)|[(,]\\s*${name}\\s*[,)]\\s*(?:=>|\\{)`, 'g')) ?? []).length === 1;
}

/** `'Default login: admin / S3cret-9'`: an account of the program printed whenever it starts. */
function printsPassword(a: AstNode): boolean {
  const text = getStringValue(a) ?? '';
  return !/:\/\/[^\s]*\/|\bseed(?:ing|ed)\b/i.test(text) && (/\b(?:default|seed|demo|admin|initial)\b.*\bpassword\s*(?:is\s*)?[:=]\s*(?=\S*\d)[^\s<>[\]{}*]{5,}/i.test(text)
    || /\b(?:users?|admin|login|credentials?|accounts?)\s*(?:->|=>|[:=(])\s*[a-z][\w.@-]*\s?\/\s?(?=[^\s/]*[A-Za-z])(?=[^\s/]*\d)[^\s/<>{}]{6,}(?=\s|$)/i.test(text));
}

/** A command-line tool prints to the terminal of whoever runs it. */
const COMMAND_LINE = /(?:^|\/)(?:[\w-]*scripts|cli|bin|tools)\//i;

function logging(p: Parsed, out: RawDetection[], helpers: Passes, settings: boolean) {
  const held = secretHolders(p);
  const records = fullUserRecords(p);
  const isRecord = (a: AstNode) => a.type === 'Identifier' && records.some((r) => r.name === a.name && r.scope.start! <= a.start! && r.scope.end! >= a.end!);
  // `const DEBUG = false; DEBUG && console.log(req.body)` never runs.
  const off = (t: AstNode) => t.type === 'Identifier' && new RegExp(`^const\\s+${String(t.name).replace(/\$/g, '\\$')}\\s*=\\s*false\\s*;?\\s*$`, 'm').test(p.code);
  walkAst(p.ast, (n) => {
    if ((n.type === 'LogicalExpression' && n.operator === '&&' && off(n.left as AstNode)) || (n.type === 'IfStatement' && !n.alternate && off(n.test as AstNode))) return false;
    if (n.type !== 'CallExpression') return;
    const direct = LOG_CALL.test(nodeText(p.code, n.callee as AstNode));
    // `logDebug('headers', req.headers)`: the project's own function around the logger.
    const list = (direct ? args(n) : passedOn(p, n, helpers)).filter((a) => a.type !== 'BinaryExpression' || !joinsObjects(p, a));
    if (list.some((a) => namesSensitiveValue(p, a, held) || isRecord(a) || printsPassword(a) || (settings && isWholeSettings(p, a)))) {
      if (!COMMAND_LINE.test(p.path) || (direct && !/^console\./.test(nodeText(p.code, n.callee as AstNode)))) report(p, 'BE-SENSITIVE-LOG', n, out);
    }
    else if (direct && list.some((a) => (a.type === 'TemplateLiteral' || (a.type === 'BinaryExpression' && a.operator === '+')) && REQUEST_TEXT.test(nodeText(p.code, a)))) {
      report(p, 'BE-LOG-INJECTION', n, out);
    }
  });
}

/** `res.send(...)`, `res.status(500).json(...)`, `response.end(...)`. */
/** Next.js, Remix and Hono answer with a value of their own instead of a `res` that is handed in. */
const STATIC_ANSWER = /^(?:(?:Next)?Response\.json|c\.json|json)$/;

function responseBody(p: Parsed, n: AstNode): AstNode | undefined {
  if (n.type !== 'CallExpression') return;
  const callee = n.callee as AstNode;
  if (STATIC_ANSWER.test(nodeText(p.code, callee))) return callee.type !== 'Identifier' || /from ['"]@remix-run\/|from ['"](?:react-router|@sveltejs\/kit)['"]/.test(p.code) ? args(n)[0] : undefined;
  if (!/^(?:send|json|write|end|jsonp)$/.test(getMemberName(callee) ?? '')) return;
  return /^(?:res|response|reply)\b/.test(nodeText(p.code, callee.object as AstNode)) ? args(n)[0] : undefined;
}

const ERROR_NAME = /^(?:e|ex|err|error|exception)$/;

function isRawError(p: Parsed, n: AstNode, own?: (n: AstNode) => boolean): boolean {
  if (n.type === 'Identifier') return ERROR_NAME.test(String(n.name)) && !own?.(n);
  if (getMemberName(n) === 'stack') return ERROR_NAME.test(nodeText(p.code, n.object as AstNode));
  if (n.type === 'TemplateLiteral') return ((n.expressions as AstNode[]) ?? []).some((x) => isRawError(p, x, own));
  if (n.type === 'BinaryExpression' && n.operator === '+') return isRawError(p, n.left as AstNode, own) || isRawError(p, n.right as AstNode, own);
  if (n.type === 'ObjectExpression') return ((n.properties as AstNode[]) ?? []).some((x) => x.type === 'ObjectProperty' && isRawError(p, x.value as AstNode, own));
  return false;
}

/** Only the error's text goes out (`err.message`, `'failed: ' + err`), not the object with its stack, query and fields. */
function onlyText(p: Parsed, n: AstNode): boolean {
  if (/\.(?:stack|sql|sqlMessage)\b|JSON\.stringify|util\.inspect/.test(nodeText(p.code, n))) return false;
  if (n.type === 'ObjectExpression') return ((n.properties as AstNode[]) ?? []).every((x) => x.type !== 'ObjectProperty' || !isRawError(p, x.value as AstNode) || onlyText(p, x.value as AstNode));
  return n.type !== 'Identifier';
}
const errorRepeats = (p: Parsed, n: AstNode) => (onlyText(p, n) ? 'error-text' : undefined);

/** Names like `error` that hold a value of the application's own: the last part of a `[result, error]` pair, a validator's verdict, a text parameter. */
function applicationErrors(p: Parsed): (n: AstNode) => boolean {
  const bound = caughtErrors(p).map((c) => ({ ...c, own: false }));
  const functions: AstNode[] = [];
  walkAst(p.ast, (n) => {
    if (isFunction(n)) functions.push(n);
  });
  const enclosing = (n: AstNode) => functions.filter((f) => f.start! <= n.start! && f.end! >= n.end!).pop() ?? p.ast;
  const fixedText = (n: AstNode | undefined): boolean => n?.type === 'ConditionalExpression' ? fixedText(n.consequent as AstNode) && fixedText(n.alternate as AstNode) : n?.type === 'StringLiteral';
  walkAst(p.ast, (n, parent) => {
    if (n.type === 'VariableDeclarator' || n.type === 'AssignmentExpression') {
      const id = (n.id ?? n.left) as AstNode;
      const names = id.type === 'ArrayPattern' ? ((id.elements as (AstNode | null)[]) ?? []).slice(1)
        : id.type === 'ObjectPattern' && /\.(?:validate|validateAsync|safeParse|safeParseAsync)\(/.test(nodeText(p.code, (n.init ?? n.right) as AstNode)) ? ((id.properties as AstNode[]) ?? []).map((x) => x.value as AstNode)
        : parent?.kind === 'const' && fixedText(n.init as AstNode) ? [id] : [];
      for (const x of names) if (x && ERROR_NAME.test(paramName(x))) bound.push({ name: paramName(x), scope: enclosing(n), own: true });
    }
    if (!isFunction(n)) return;
    const before = p.code.slice(Math.max(0, n.start! - 800), n.start!);
    const docs = /\/\*\*(?:(?!\*\/)[\s\S])*\*\/[^;{}]*$/.exec(before)?.[0] ?? '';
    for (const x of (n.params as AstNode[]) ?? []) {
      const name = paramName(x);
      if (ERROR_NAME.test(name) && (/^\w+\??\s*:\s*string$/.test(nodeText(p.code, x)) || new RegExp(`@param\\s*\\{string\\}\\s*${name}\\b`).test(docs))) bound.push({ name, scope: n, own: true });
    }
  });
  const width = (n: AstNode) => n.end! - n.start!;
  return (n) => {
    const around = bound.filter((b) => b.name === n.name && b.scope.start! <= n.start! && b.scope.end! >= n.end!);
    // The nearest binding decides; a text parameter is also listed as a possible error of the same function.
    return around.sort((a, b) => width(a.scope) - width(b.scope) || Number(b.own) - Number(a.own))[0]?.own ?? false;
  };
}

/** Variables holding one full account record, with password hash and tokens still on it. */
function fullUserRecords(p: Parsed, hidesPassword = false) {
  // A name holds a record only inside the function that loaded it: `rows` in another handler is another value.
  const names: { name: string; scope: AstNode }[] = [];
  const functions: AstNode[] = [];
  walkAst(p.ast, (n) => {
    if (isFunction(n)) functions.push(n);
  });
  const enclosing = (n: AstNode) => functions.filter((f) => f.start! <= n.start! && f.end! >= n.end!).pop() ?? p.ast;
  if (/select\s*:\s*false|toJSON\s*[(:=]|delete\s+\w+(?:\.\w+)*\.password|\.password\s*=\s*undefined/.test(p.code)) return names;
  // Model calls, and the native MongoDB driver's `collection('users')`.
  const loads = /\b(?:User|Users|Account|Member|Admin|UserModel|db\.user|prisma\.user)\w*\.(?:findOne|findAll|findById|findByPk|findUnique|findFirst)\s*\(|\bcollection\(\s*['"]users['"]\s*\)\s*\.\s*(?:findOneAndUpdate|findAndModify)\s*\(|(?<![\w$])prisma\.user\.(?:create|update|upsert|delete|findMany)\s*\(|\bcollection\(\s*['"]users['"]\s*\)\s*\.\s*(?:findOne|find\([^()]*\)(?:\s*\.\s*\w+\([^()]*\))*\s*\.\s*toArray)\s*\(/;
  // `.select('+password')` asks for a hidden column back.
  const projected = /\.select\s*\((?!\s*['"][^'"]*\+)|\battributes\b|\bprojection\b|\bselect\s*:|-password|password['"]?\s*:\s*(?:0|false)\b/;
  // A commented-out query is not a query.
  const uncommented = (text: string) => text.replace(/\/\*[\s\S]*?\*\/|(?<![:'"\\])\/\/[^\n]*/g, '');
  walkAst(p.ast, (n) => {
    if (n.type === 'VariableDeclarator') {
      const text = uncommented(nodeText(p.code, n.init as AstNode));
      const hidden = hidesPassword && /prisma\.user\.(?:create|update|upsert|delete|findMany)/.test(text);
      // Only the query itself: a load inside the `.then` chain belongs to another name.
      if (paramName(n.id as AstNode) && loads.test(text.split(/=>|\bfunction\b/)[0]) && !projected.test(text) && !hidden) names.push({ name: paramName(n.id as AstNode), scope: enclosing(n) });
      // `const user = result;` renames the record.
      const source = (n.init as AstNode | undefined)?.type === 'Identifier' ? names.find((r) => r.name === (n.init as AstNode).name && r.scope.start! <= n.start! && r.scope.end! >= n.end!) : undefined;
      if (source) names.push({ name: paramName(n.id as AstNode), scope: source.scope });
    }
    if (n.type === 'CallExpression') {
      const text = uncommented(nodeText(p.code, n.callee as AstNode));
      const callback = args(n).find((a) => isFunction(a));
      // `db.query(sql, (err, rows) => ...)` with `SELECT * FROM users`, in a file that knows about passwords.
      if (callback && /\.(?:query|execute|all|get)$/.test(text) && /passw/i.test(p.code)) {
        const sql = args(n)[0]?.type === 'Identifier' ? builtInside(p, n, String(args(n)[0].name)).map((v) => nodeText(p.code, v)).join(' ') : nodeText(p.code, args(n)[0]);
        const rows = paramName(((callback.params as AstNode[]) ?? [])[1]);
        if (rows && /\bSELECT\s+\*\s+FROM\s+[`"]?(?:users?|accounts?|members?|customers?)\b/i.test(sql)) names.push({ name: rows, scope: callback });
      }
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
    // A 4xx exception's message is written for the client; an object body or a server fault is checked.
    if (n.type === 'NewExpression' && /(?:Http|[A-Z]\w+)Exception$/.test(nodeText(p.code, n.callee as AstNode)) && args(n)[0]) {
      const text = nodeText(p.code, args(n)[0]);
      const forClient = /(?:BadRequest|Unauthorized|Forbidden|NotFound|Conflict|UnprocessableEntity)Exception$/.test(nodeText(p.code, n.callee as AstNode)) && !/process\.env|\.stack\b|\.sql|:\s*(?:e|ex|err|error)\s*[,}]/.test(text);
      if ((args(n)[0].type === 'ObjectExpression' && !forClient) || /InternalServer/.test(nodeText(p.code, n))) bodies.push(args(n)[0]);
    }
  });
  return bodies;
}

const SECRET_ENV = /^process\.env\.\w*(?:SECRET|PASSWORD|PRIVATE_KEY|API_KEY|TOKEN|DATABASE_URL|DB_URL|CONNECTION_STRING|_DSN)$/;
/** A branch on the runtime environment: what it shows outside production is not the production response. */
const ENV_TEST = /NODE_ENV|\bdevelopment\b|\bproduction\b|\bis_?(?:Dev|Prod)(?:elopment|uction)?\b|get\(\s*['"]env['"]\s*\)/i;
const ERROR_DETAIL = /^(?:message|sqlMessage|sql|stack)$/;

/** Names that hold a failure: catch bindings, `.catch()` callbacks and error-first callback parameters. */
/** `try { doc = parse(query) }`: the parser tells the caller what is wrong with the caller's own text. */
function onlyParses(p: Parsed, block: AstNode): boolean {
  let calls = 0;
  let other = false;
  walkAst(block, (n) => {
    if (n.type === 'NewExpression' || n.type === 'AwaitExpression') other = true;
    if (n.type !== 'CallExpression') return;
    calls++;
    if (!/^(?:JSON\.parse|parse|gql|parseQuery|\w*[sS]chema\.parse)$/.test(nodeText(p.code, n.callee as AstNode))) other = true;
  });
  return calls === 1 && !other && ((block.body as AstNode[]) ?? []).length === 1;
}

function caughtErrors(p: Parsed) {
  const caught: { name: string; scope: AstNode; fromSql?: boolean }[] = [];
  const harmless = new Set<AstNode>();
  walkAst(p.ast, (n, parent) => {
    if (n.type === 'TryStatement' && onlyParses(p, n.block as AstNode)) harmless.add(n.handler as AstNode);
    if (n.type === 'CatchClause' && !harmless.has(n) && paramName(n.param as AstNode)) caught.push({ name: paramName(n.param as AstNode), scope: n, fromSql: parent?.type === 'TryStatement' && /(?<!\b(?:req|request|\w*[eE]xecutor|\w*[rR]unner))\.(?:query|execute|prepare|raw|\$queryRaw(?:Unsafe)?)\s*(?:<[^>\n]*>)?[(`]/.test(nodeText(p.code, parent.block as AstNode)) });
    if (isFunction(n)) {
      ((n.params as AstNode[]) ?? []).forEach((param, i) => {
        const name = paramName(param);
        // Past the first position `e` is usually an event or element.
        if (ERROR_NAME.test(name) && (i === 0 || name.length > 2)) caught.push({ name, scope: n });
      });
    }
    if (n.type === 'CallExpression' && getMemberName(n.callee as AstNode) === 'catch') {
      const callback = args(n)[0];
      const name = callback && isFunction(callback) ? paramName(((callback.params as AstNode[]) ?? [])[0]) : '';
      if (name) caught.push({ name, scope: callback });
    }
  });
  return caught;
}

/** True when `v` hands the client the internals of a failure. */
function errorDetail(p: Parsed, v: AstNode, errors: ReturnType<typeof caughtErrors>): boolean {
  // The message of an error whose type the handler has checked is one the application wrote for the client.
  const message = (e: AstNode | undefined) => {
    let root = e;
    // `(error as Error).message`
    while (root && /MemberExpression$|^TS(?:As|NonNull|Satisfies)|^Parenthesized/.test(root.type)) root = (root.object ?? root.expression) as AstNode;
    if (root?.type !== 'Identifier') return false;
    const name = String(root.name);
    const held = errors.filter((x) => x.name === name && x.scope.start! <= v.start! && x.scope.end! >= v.end!).pop();
    // `err instanceof Error` is true for the database's own errors as well.
    return !!held && !new RegExp(`\\b${name}\\s+instanceof\\b${held.fromSql ? '(?!\\s+Error\\b)' : ''}|\\b${name}\\??\\.(?:name|code|type|message)\\s*[!=]==?`).test(nodeText(p.code, held.scope));
  };
  if (v.type === 'CallExpression') {
    const callee = v.callee as AstNode;
    if (getMemberName(callee) === 'toString') return message(callee.object as AstNode);
    return /^(?:String|JSON\.stringify|util\.inspect)$/.test(nodeText(p.code, callee)) && !!args(v)[0] && message(args(v)[0]);
  }
  // A stack trace is internal whatever the error's type.
  if (getMemberName(v) === 'stack' && ERROR_NAME.test(nodeText(p.code, v.object as AstNode))) return true;
  return ERROR_DETAIL.test(getMemberName(v) ?? '') && message(v);
}

/** Object literals held in a variable, plus later `name.key = value` writes, so a response can be followed back to them. */
function heldObjects(p: Parsed) {
  const held: { name: string; scope: AstNode; object: AstNode }[] = [];
  const functions: AstNode[] = [];
  walkAst(p.ast, (n) => {
    if (isFunction(n)) functions.push(n);
  });
  const enclosing = (n: AstNode) => functions.filter((f) => f.start! <= n.start! && f.end! >= n.end!).pop() ?? p.ast;
  const find = (name: string, at: AstNode) => held.filter((h) => h.name === name && h.scope.start! <= at.start! && h.scope.end! >= at.end!).pop();
  walkAst(p.ast, (n) => {
    if (n.type === 'VariableDeclarator' && (n.init as AstNode | undefined)?.type === 'ObjectExpression') {
      const object = n.init as AstNode;
      held.push({ name: paramName(n.id as AstNode), scope: enclosing(n), object: { ...object, properties: [...((object.properties as AstNode[]) ?? [])] } });
    }
    // `const message = err.message || 'failed'`, unless the text is chosen by status or replaced later.
    const init = n.type === 'VariableDeclarator' ? n.init as AstNode | undefined : undefined;
    if (init && paramName(n.id as AstNode) && /^(?:MemberExpression|OptionalMemberExpression|LogicalExpression|TemplateLiteral)$/.test(init.type) && /\b(?:e|ex|err|error|exception)\)?\??\.(?:message|stack|sqlMessage)\b/.test(nodeText(p.code, init))) {
      const scope = enclosing(n);
      if (!new RegExp(`(?<![\\w.])${paramName(n.id as AstNode)}\\s*=(?!=)`).test(nodeText(p.code, scope).replace(nodeText(p.code, n), ''))) held.push({ name: paramName(n.id as AstNode), scope, object: init });
    }
    const left = n.type === 'AssignmentExpression' ? (n.left as AstNode) : undefined;
    if (left?.type === 'MemberExpression' && !left.computed && (left.object as AstNode).type === 'Identifier') {
      const target = find(String((left.object as AstNode).name), n);
      if (target?.object.properties) (target.object.properties as AstNode[]).push({ type: 'ObjectProperty', key: left.property, value: n.right, start: n.start, end: n.end, loc: n.loc } as AstNode);
    }
  });
  return (v: AstNode, at: AstNode): AstNode => (v.type === 'Identifier' ? find(String(v.name), at)?.object ?? v : v);
}

interface Facts { errors: ReturnType<typeof caughtErrors>; resolve: ReturnType<typeof heldObjects>; own: ReturnType<typeof applicationErrors> }

/** Secrets, error internals and passwords placed anywhere inside a response value. */
function leaksInside(p: Parsed, body: AstNode, deep: boolean, facts: Facts, out: RawDetection[], view = false) {
  const seen = new Set<AstNode>();
  const visit = (node: AstNode | undefined, key: string): void => {
    if (!node) return;
    const v = facts.resolve(node, body);
    if (seen.has(v)) return;
    seen.add(v);
    if (v.type === 'ObjectExpression') {
      for (const x of (v.properties as AstNode[]) ?? []) {
        if (x.type === 'SpreadElement') visit(x.argument as AstNode, '');
        else if (x.type === 'ObjectProperty') {
          // The statement the server ran shows table and column names.
          if (deep && /sql|query/i.test(keyName(x)) && /^[`'"]\s*(?:SELECT\s[\s\S]*\bFROM\b|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)/i.test(nodeText(p.code, x.value as AstNode))) report(p, 'BE-ERROR-EXPOSURE', x, out);
          visit(x.value as AstNode, keyName(x));
        }
      }
      return;
    }
    if (v.type === 'ArrayExpression') return void ((v.elements as (AstNode | null)[]) ?? []).forEach((e) => visit(e ?? undefined, key));
    if (v.type === 'ConditionalExpression') {
      if (ENV_TEST.test(nodeText(p.code, v.test as AstNode))) return;
      visit(v.consequent as AstNode, key);
      return visit(v.alternate as AstNode, key);
    }
    if (v.type === 'LogicalExpression' && v.operator === '&&' && ENV_TEST.test(nodeText(p.code, v.left as AstNode))) return;
    if (v.type === 'LogicalExpression' || (v.type === 'BinaryExpression' && v.operator === '+')) {
      visit(v.left as AstNode, key);
      return visit(v.right as AstNode, key);
    }
    if (v.type === 'TemplateLiteral') return void ((v.expressions as AstNode[]) ?? []).forEach((e) => visit(e, key));
    const text = nodeText(p.code, v);
    // A view is often handed a browser key (maps, analytics) on purpose.
    if ((SECRET_ENV.test(text) && !(view && /(?:API_KEY|TOKEN)$/.test(text))) || (deep && text === 'process.env')) return report(p, 'BE-ENV-EXPOSURE', v, out);
    // `result.error = err; res.send(result)`: the raw object sits inside the response.
    if (key && v.type === 'Identifier' && !facts.own(v) && facts.errors.some((e) => e.name === v.name && e.scope.start! <= v.start! && e.scope.end! >= v.end!)) return report(p, 'BE-ERROR-EXPOSURE', v, out);
    // `const message = err.message; return json({ error: message })`
    const caught = key && v.type === 'Identifier' ? facts.errors.filter((e) => e.fromSql && e.scope.start! <= v.start! && e.scope.end! >= v.end!).pop() : undefined;
    if (caught) walkAst(caught.scope, (n) => { if (n.type === 'VariableDeclarator' && paramName(n.id as AstNode) === v.name && n.init) visit(n.init as AstNode, ''); });
    if (errorDetail(p, v, facts.errors)) return report(p, 'BE-ERROR-EXPOSURE', v, out, undefined, errorRepeats(p, v));
    if (deep && /^\w*password(?:Hash)?$/i.test(key) && /password(?:Hash)?$/i.test(v.type === 'Identifier' ? String(v.name) : getMemberName(v) ?? '')) report(p, 'BE-USER-RECORD-EXPOSURE', v, out);
  };
  visit(body, '');
}

/** A Nest provider that returns the whole environment hands it to whichever controller sends the result. */
function providedEnvironment(p: Parsed, out: RawDetection[]) {
  if (!/@(?:Injectable|Controller|Resolver)\(/.test(p.code)) return;
  walkAst(p.ast, (n) => {
    if (n.type !== 'ReturnStatement' || n.argument == null) return;
    walkAst(n.argument as AstNode, (x) => {
      if (x.type === 'ObjectProperty' && nodeText(p.code, x.value as AstNode) === 'process.env') report(p, 'BE-ENV-EXPOSURE', x, out);
    });
  });
}

/** Validators run on whatever the request holds: `body('email').matches(/…/)`, `z.string().regex(/…/)`, `Joi.string().pattern(/…/)`. */
function slowValidators(p: Parsed, out: RawDetection[]) {
  if (!/express-validator|['"](?:zod|joi|yup|@hapi\/joi)['"]/.test(p.code)) return;
  walkAst(p.ast, (n) => {
    if (n.type !== 'CallExpression' || !/^(?:matches|regex|pattern)$/.test(getMemberName(n.callee as AstNode) ?? '')) return;
    const pattern = args(n)[0];
    if (pattern?.type === 'RegExpLiteral' && backtracksExponentially(String(pattern.pattern))) report(p, 'BE-SLOW-VALIDATOR', n, out);
  });
}

/** A credential in the URL ends up in server logs, proxy logs and browser history. */
function passwordInQuery(p: Parsed, out: RawDetection[]) {
  const secret = /^(?:(?:new|old|current|user)?_?(?:password|passwd|pwd)|secret|client_?secret|api_?key)$/i;
  walkAst(p.ast, (n) => {
    if (/MemberExpression$/.test(n.type) && /^(?:req|request)\.query\.(?:(?:new|old|current|user)?_?(?:[Pp]assword|passwd|[Pp]wd)|secret|client_?[Ss]ecret)$/.test(nodeText(p.code, n))) report(p, 'BE-PASSWORD-IN-QUERY', n, out);
    // `const { username, password } = req.query`
    if (n.type === 'VariableDeclarator' && (n.id as AstNode).type === 'ObjectPattern' && /^(?:req|request)\.query$/.test(nodeText(p.code, n.init as AstNode))
      && ((n.id as AstNode).properties as AstNode[]).some((x) => x.type === 'ObjectProperty' && secret.test(nodeText(p.code, x.key as AstNode)))) report(p, 'BE-PASSWORD-IN-QUERY', n, out);
    // `const p = searchParams.get('p')`, which is then compared with a password.
    if (n.type === 'VariableDeclarator' && paramName(n.id as AstNode) && /^(?:(?:req|request)\.query\.\w+|[\w.()]*\bsearchParams\.get\()/.test(nodeText(p.code, n.init as AstNode))
      && new RegExp(`\\bpassw(?:or)?d\\s*={1,3}\\s*['"\`]?(?:\\$\\{\\s*)?${paramName(n.id as AstNode)}\\b`, 'i').test(p.code)) report(p, 'BE-PASSWORD-IN-QUERY', n, out);
    // `router.delete('/posts/:password')`
    if (n.type === 'CallExpression' && /^(?:app|router|\w*Router|server|fastify)\.(?:get|post|put|patch|delete)$/.test(nodeText(p.code, n.callee as AstNode)) && /\/:(?:password|passwd|pwd)\b/i.test(getStringValue(args(n)[0]) ?? '')) report(p, 'BE-PASSWORD-IN-QUERY', n, out);
    // NestJS binds the query parameter in a decorator: `@Query('secret') secret`.
    if (n.type === 'Decorator') {
      const call = n.expression as AstNode;
      if (call.type === 'CallExpression' && nodeText(p.code, call.callee as AstNode) === 'Query' && secret.test(getStringValue(args(call)[0]) ?? '')) report(p, 'BE-PASSWORD-IN-QUERY', n, out);
    }
  });
}

/** `if (app.get('env') === 'development') { ... }`: the verbose handler production never installs. */
function developmentBlocks(p: Parsed): AstNode[] {
  const blocks: AstNode[] = [];
  walkAst(p.ast, (n) => {
    if (n.type === 'IfStatement' && ENV_TEST.test(nodeText(p.code, n.test as AstNode)) && /^[^|]*(?:={2,3}\s*['"](?:development|dev|local)['"]|\bis_?Dev\w*)[^|]*$/i.test(nodeText(p.code, n.test as AstNode))) blocks.push(n.consequent as AstNode);
  });
  return blocks;
}

/** `app.use(maskErrors)` where the middleware replaces `res.json` and answers every 5xx with a body of its own. */
function masksServerErrors(files: Parsed[]): boolean {
  return files.some((p) => {
    if (!/\.json\s*=/.test(p.code)) return false;
    let found = false;
    walkAst(p.ast, (fn) => {
      const name = isFunction(fn) ? paramName(fn.id as AstNode) || (new RegExp('(\\w+)\\s*=\\s*(?:async\\s*)?$').exec(p.code.slice(Math.max(0, fn.start! - 80), fn.start!))?.[1] ?? '') : '';
      if (!name || found) return;
      walkAst(fn.body as AstNode, (n) => {
        if (n.type !== 'AssignmentExpression' || !/^(?:res|response)\.json$/.test(nodeText(p.code, n.left as AstNode)) || !isFunction(n.right as AstNode)) return;
        const text = nodeText(p.code, n.right as AstNode);
        // shortcut: routes mounted before the middleware are taken as masked too, follow the order if that hides a real one.
        if (/statusCode\s*(?:<|>=)\s*500/.test(text) && /\w+(?:\.call\(\s*(?:this|res)\s*,\s*|\(\s*)\{/.test(text) && files.some((f) => new RegExp(`\\.use\\(\\s*(?:\\w+\\.)?${name}\\s*[,)]`).test(f.code))) found = true;
      });
    });
    return found;
  });
}

interface ExposureFacts { hidesPassword: boolean; requestUserIsRecord: boolean; masksServerErrors: boolean; answers: Passes }

/** Middleware that puts the loaded account itself on the request: `req.user = account`. */
function assignsRecordToRequest(p: Parsed, hidesPassword: boolean): boolean {
  if (!/\breq\.user\s*=/.test(p.code)) return false;
  const records = fullUserRecords(p, hidesPassword);
  // Naming the columns does not help when a secret is among them.
  const named = /\battributes\s*:\s*\[[^\]]*['"](?:password\w*|\w*[sS]ecret|\w*[tT]oken)['"]/.test(p.code);
  let found = false;
  walkAst(p.ast, (n) => {
    if (n.type !== 'AssignmentExpression' || nodeText(p.code, n.left as AstNode) !== 'req.user') return;
    const name = paramName(n.right as AstNode);
    if (name && (named || records.some((r) => r.name === name && r.scope.start! <= n.start! && r.scope.end! >= n.end!))) found = true;
  });
  return found;
}

function exposure(p: Parsed, all: RawDetection[], project: ExposureFacts) {
  const out: RawDetection[] = [];
  exposures(p, out, project);
  const blocks = out.length ? developmentBlocks(p) : [];
  if (out.length && project.masksServerErrors) walkAst(p.ast, (n) => {
    if (n.type === 'CallExpression' && /^(?:res|response)\.status\(\s*5\d\d\s*\)\.json$/.test(nodeText(p.code, n.callee as AstNode))) blocks.push(n);
  });
  all.push(...out.filter((d) => d.ruleId !== 'BE-ERROR-EXPOSURE' || !blocks.some((b) => nodeLine(b) <= d.line! && b.loc!.end.line >= d.line!)));
}

function exposures(p: Parsed, out: RawDetection[], project: ExposureFacts) {
  const records = fullUserRecords(p, project.hidesPassword);
  const facts: Facts = { errors: caughtErrors(p), resolve: heldObjects(p), own: applicationErrors(p) };
  const rawError = (n: AstNode): boolean => isRawError(p, n, facts.own);
  const holdsRecord = (v: AstNode, at: AstNode) => v.type === 'Identifier' && records.some((r) => r.name === v.name && r.scope.start! <= at.start! && r.scope.end! >= at.end!);
  const propertyValues = (body: AstNode) => (body.type === 'ObjectExpression' ? ((body.properties as AstNode[]) ?? []).map((x) => (x.type === 'SpreadElement' ? x.argument : x.value) as AstNode).filter(Boolean) : [body]);
  for (const body of returnedBodies(p)) {
    leaksInside(p, body, true, facts, out);
    // `new InternalServerErrorException(err)` sends the fields of the error: path, query, code.
    if (body.type === 'Identifier' && rawError(body)) report(p, 'BE-ERROR-EXPOSURE', body, out);
    if (propertyValues(facts.resolve(body, body)).some((v) => holdsRecord(v, body))) report(p, 'BE-USER-RECORD-EXPOSURE', body, out);
  }
  walkAst(p.ast, (n) => {
    // A password placed in a token is readable by anyone who holds the token.
    if (n.type === 'CallExpression' && /^(?:(?:jwt|jsonwebtoken)\.sign|(?:this\.)?jwtService\.sign(?:Async)?)$/i.test(nodeText(p.code, n.callee as AstNode)) && args(n)[0]) {
      const payload = facts.resolve(args(n)[0], n);
      if (payload.type === 'ObjectExpression' && ((payload.properties as AstNode[]) ?? []).some((x) => x.type === 'ObjectProperty' && (/^(?:password|passwordHash)$/i.test(keyName(x)) || holdsRecord(x.value as AstNode, n)))) {
        report(p, 'BE-USER-RECORD-EXPOSURE', n, out);
      }
    }
    // Koa answers by assigning the body.
    if (n.type === 'AssignmentExpression' && /^ctx\.(?:response\.)?body$/.test(nodeText(p.code, n.left as AstNode))) {
      const value = n.right as AstNode;
      if (rawError(value)) report(p, 'BE-ERROR-EXPOSURE', n, out, undefined, errorRepeats(p, value));
      else leaksInside(p, value, true, facts, out);
    }
    if (n.type !== 'CallExpression') return;
    for (const a of passedOn(p, n, project.answers)) leaksInside(p, a, false, facts, out);
    const callee = nodeText(p.code, n.callee as AstNode);
    const [first, second] = args(n);
    if (/^(?:res|response|reply)\.redirect$/.test(callee) && args(n).some((a) => a.type === 'TemplateLiteral' && /[?&](?:token|access_token|password|secret|api_?key|session_?id)=\$\{/i.test(nodeText(p.code, a)))) report(p, 'BE-PASSWORD-IN-QUERY', n, out);
    // What a view renders or a flash message shows reaches the user as much as a JSON body.
    const shown = /^(?:res|response)(?:\.status\([^()]*\))?\.render$/.test(callee) || /^(?:req|request)\.flash$/.test(callee) ? second : undefined;
    if (shown) {
      if (/flash$/.test(callee) && rawError(shown)) report(p, 'BE-ERROR-EXPOSURE', n, out, undefined, errorRepeats(p, shown));
      else {
        leaksInside(p, shown, false, facts, out, true);
        const held = facts.resolve(shown, n);
        if (held.type === 'ObjectExpression' && ((held.properties as AstNode[]) ?? []).some((x) => x.type === 'ObjectProperty' && (x.value as AstNode).type === 'ConditionalExpression' && !ENV_TEST.test(nodeText(p.code, (x.value as AstNode).test as AstNode)) && rawError((x.value as AstNode).consequent as AstNode))) report(p, 'BE-ERROR-EXPOSURE', n, out);
      }
      return;
    }
    const sent = responseBody(p, n);
    if (!sent || !first) return;
    if (project.requestUserIsRecord && nodeText(p.code, sent) === 'req.user') report(p, 'BE-USER-RECORD-EXPOSURE', n, out);
    const body = facts.resolve(sent, n);
    const text = nodeText(p.code, sent);
    const answered = STATIC_ANSWER.test(callee);
    // An error's text is only sure to be an internal one here when it comes from a statement sent to the database.
    leaksInside(p, sent, false, answered ? { ...facts, errors: facts.errors.filter((e) => e.fromSql) } : facts, out);
    // Fastify routes `reply.send(error)` to its error handler, which is the intended way to fail.
    const framework = sent.type === 'Identifier' && /^reply\b/.test(callee);
    // Layer 2 already reports `{ error: err }` and `err.stack` passed to res.json().
    const alreadyReported = getMemberName(n.callee as AstNode) === 'json' && /\b(?:err|error)\.stack\b|\{\s*(?:error|err)\s*:\s*(?:err|error)\s*\}/.test(text);
    if (!alreadyReported && !framework && !answered && rawError(sent)) report(p, 'BE-ERROR-EXPOSURE', n, out, undefined, errorRepeats(p, sent));
    const values = propertyValues(body);
    if (values.some((v) => nodeText(p.code, v) === 'process.env')) report(p, 'BE-ENV-EXPOSURE', n, out);
    const properties = body.type === 'ObjectExpression' ? ((body.properties as AstNode[]) ?? []) : [];
    const leaked = properties.filter((x) => x.type === 'ObjectProperty' && ((/^(?:password|passwordHash|password_hash)$/i.test(keyName(x)) && /MemberExpression|Identifier/.test((x.value as AstNode).type) && (x.value as AstNode).name !== 'undefined') || holdsRecord(x.value as AstNode, n)));
    // A field written into a held object is reported where it was written.
    for (const x of leaked) report(p, 'BE-USER-RECORD-EXPOSURE', body === sent ? n : x, out);
    if (!leaked.length && values.some((v) => holdsRecord(v, n))) report(p, 'BE-USER-RECORD-EXPOSURE', n, out);
  });
}

/** Query shapes that pull password columns into a result meant for display. */
function selectedPasswords(p: Parsed, out: RawDetection[]) {
  walkAst(p.ast, (n) => {
    if (n.type === 'StringLiteral' || n.type === 'TemplateLiteral') {
      const sql = nodeText(p.code, n);
      const columns = /^[`'"]\s*SELECT\b([\s\S]*?)\bFROM\b/i.exec(sql)?.[1];
      // A login looks one account up by name and needs its hash; a listing or a join over other rows does not.
      // Accounts, not the logins the application keeps for other systems.
      const table = /\bFROM\s+((?:[`"[]?\w+[`"\]]?\s*\.\s*)?[`"[]?\w+)/i.exec(sql)?.[1] ?? '';
      const accounts = !table || /\bJOIN\b/i.test(sql) || /user|account|member|customer|employee|admin|login|person|people|student|staff|profile|client|auth/i.test(table.split('.').pop()!);
      if (accounts && columns && /(?:^|,)\s*(?:\w+\.)?password(?:_?hash)?\b(?!\s*[=<>)])/i.test(columns) && !/\bWHERE\b[\s\S]*\b(?:user_?name|email|login)\b/i.test(sql) && (/\bJOIN\b/i.test(sql) || !/\bWHERE\b/i.test(sql))) report(p, 'BE-USER-RECORD-EXPOSURE', n, out);
    }
    if (n.type !== 'CallExpression') return;
    const method = getMemberName(n.callee as AstNode);
    const options = args(n)[0];
    if (!options || options.type !== 'ObjectExpression') return;
    const text = nodeText(p.code, options);
    if (method === 'findMany' && /\bselect\s*:\s*\{[^{}]*\bpassword\s*:\s*true\b/.test(text)) report(p, 'BE-USER-RECORD-EXPOSURE', n, out);
    // Sequelize joins the whole account row unless the include names its attributes.
    if (method === 'findAll' && /\binclude\s*:\s*\[?\s*(?:['"]users?['"]|(?:db\.)?(?:users?|User)\b)/.test(text) && !/\battributes\b/.test(text)) {
      const rest = p.code.slice(n.start!, n.start! + 600);
      const name = /\.then\(\s*(?:async\s*)?\(?\s*(\w+)/.exec(rest)?.[1] ?? /(\w+)\s*=\s*await\s+[\w.]*$/.exec(p.code.slice(Math.max(0, n.start! - 80), n.start!))?.[1];
      if (name && new RegExp(`\\.(?:json|send)\\(\\s*${name}\\b`).test(rest)) report(p, 'BE-USER-RECORD-EXPOSURE', n, out);
    }
  });
}

/** Developer consoles switched on unconditionally, and the project root served as static files. */
function debugSurfaces(p: Parsed, out: RawDetection[]) {
  walkAst(p.ast, (n) => {
    if (n.type === 'CallExpression' || n.type === 'NewExpression') {
      const callee = nodeText(p.code, n.callee as AstNode);
      const [first] = args(n);
      if (/^(?:graphqlHTTP|ApolloServer|createYoga|createHandler|mercurius)$/.test(callee) && first?.type === 'ObjectExpression') {
        for (const x of (first.properties as AstNode[]) ?? []) {
          if (x.type === 'ObjectProperty' && /^(?:graphiql|playground|debug)$/.test(keyName(x)) && (x.value as AstNode).type === 'BooleanLiteral' && (x.value as AstNode).value === true) report(p, 'BE-DEBUG-INTERFACE', x, out);
        }
      }
      if (/(?:^|\.)static$|^serveStatic$/.test(callee) && first && /^(?:__dirname|['"]\.\/?['"])$/.test(nodeText(p.code, first))) report(p, 'BE-STATIC-ROOT', n, out);
    }
    // An unset NODE_ENV defaulted to development turns every verbose error path on in production.
    if (n.type === 'AssignmentExpression' && nodeText(p.code, n.left as AstNode) === 'process.env.NODE_ENV' && getStringValue(n.right as AstNode) === 'development' && !isNotShipped(p.path)) report(p, 'BE-DEBUG-INTERFACE', n, out);
  });
}

const UNKNOWN_ACCOUNT = /\b(?:user(?:\s?name)?|e-?mail|account)\b[^'"`]{0,20}?\b(?:not\s+(?:found|exist|registered)|does\s?n[o']t\s+exist|unknown)|\bno such (?:user|account)\b|\bno (?:user|account|customer) with (?:that|this) e-?mail\b|\bunknown (?:user(?:\s?name)?|e-?mail|account)\b|\binvalid user\s?name\b(?!\s*(?:or|and|\/))/i;
const WRONG_PASSWORD = /\b(?:wrong|incorrect|invalid)\s+password\b(?!\s+(?:format|length|hash))|\bpassword\s+(?:is\s+)?(?:not\s+correct|incorrect|wrong|invalid|does\s?n[o']t match)\b|\bpassword (?:for|of) [^'"`]{0,60}\b(?:incorrect|wrong|invalid)\b|\bcheck (?:your )?password\b/i;

/** Two different failure messages at login tell an attacker which accounts exist. */
function accountEnumeration(p: Parsed, out: RawDetection[]) {
  const reported: AstNode[] = [];
  walkAst(p.ast, (fn) => {
    if (!isFunction(fn) || reported.some((r) => r.start! >= fn.start! && r.end! <= fn.end!)) return;
    // A signed-in caller changing their own password learns nothing about other accounts.
    const source = nodeText(p.code, fn);
    // Signing in writes to the session; only somebody already signed in is read from it.
    if (/\b(?:req|request)\.(?:user\w*|auth|decoded|session\.user\w*)\b(?!\s*=(?!=))|\b(?:c|ctx)\.get\(\s*['"](?:user|account)/.test(source)) return;
    // A lookup by id tells the caller nothing about a name.
    if (!/e-?mail|user_?name|login|phone|\bname\b/i.test(source)) return;
    let unknown: AstNode | undefined;
    let wrong = false;
    walkAst(fn, (n) => {
      // What goes to the log is not an answer.
      if (n.type === 'CallExpression' && LOG_CALL.test(nodeText(p.code, n.callee as AstNode))) return false;
      const text = n.type === 'StringLiteral' ? String(n.value) : n.type === 'TemplateLiteral' ? (n.quasis as AstNode[]).map((q) => String((q.value as { raw?: string }).raw ?? '')).join('…').replace(/["'`]?…["'`]?/g, '…') : '';
      if (text && UNKNOWN_ACCOUNT.test(text)) unknown = n;
      if (text && WRONG_PASSWORD.test(text)) wrong = true;
    });
    if (unknown && wrong) {
      reported.push(fn);
      report(p, 'BE-USER-ENUMERATION', unknown, out);
    }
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
    if (n.type === 'VariableDeclarator' && init?.type === 'StringLiteral' && String(init.value).length >= 3) literalKeys.add(paramName(n.id as AstNode));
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
    if ((!isInSignOut(p.code, n.start!) && /ignoreExpiration\s*:\s*true/.test(text)) || (held && /algorithms\s*:\s*\[[^\]]*["'`]none["'`]/i.test(held)) || /algorithms\s*:\s*\[?[^\]}]*\b(?:header|decoded)[\w?]*\??\.alg\b/.test(text)) {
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
/** `... AND password = '${password}'`, `INSERT INTO users (name, password) VALUES ('" + name + "', '" + user.pass + "')`: the typed password itself goes into the statement. */
function writesPasswordIntoSql(sql: string): boolean {
  const typed = '(?:\\$\\{\\s*|[\'"`]\\s*\\+\\s*)[\\w.]*pass(?:w(?:or)?d)?\\s*(?:\\}|\\+)';
  return new RegExp(`\\b(?:SELECT|UPDATE)\\b[\\s\\S]*\\bpass(?:w(?:or)?d)?\\s*=\\s*['"]*${typed}`, 'i').test(sql)
    || new RegExp(`\\bINSERT\\s+INTO\\b[\\s\\S]*\\bVALUES\\b[\\s\\S]*${typed}`, 'i').test(sql);
}

function accountRules(p: Parsed, out: RawDetection[], project: { regenerates: boolean; hashes: boolean; hooks: boolean; hashing: ReadonlySet<string>; protects: boolean; expires: boolean }) {
  const objects = new Map<string, string>();
  const statements: { name: string; at: number; text: string }[] = [];
  /** `const sql = 'INSERT …'; db.run(sql, […])`: the nearest text of that name above the call. */
  const sqlOf = (n: AstNode) => (n.type === 'Identifier' ? statements.filter((s) => s.name === n.name && s.at < n.start!).pop()?.text ?? '' : nodeText(p.code, n));
  const fromRequest = new Set<string>();
  const functions: AstNode[] = [];
  walkAst(p.ast, (n) => {
    if (isFunction(n)) functions.push(n);
  });
  /** No hook hashes on save, and nothing in the function that stores the value does either. */
  const unhashed = (at: AstNode) => {
    const fn = functions.filter((f) => f.start! <= at.start! && f.end! >= at.end!).pop() ?? p.ast;
    return !project.hooks && !/hash|bcrypt|argon|scrypt|pbkdf|\bmd5\b|\bsha\d|encrypt|digest/i.test(nodeText(p.code, fn));
  };
  /** The digest feeds a slow hash, is salted, compares a fixed key, or looks a password up in a breach list. */
  const salted = (at: AstNode) => {
    const fn = functions.filter((f) => f.start! <= at.start! && f.end! >= at.end!).pop() ?? p.ast;
    return /salt|bcrypt|argon|scrypt|pbkdf|hmac|pwned|breach|timingSafeEqual|createCipher/i.test(nodeText(p.code, fn));
  };
  walkAst(p.ast, (n) => {
    if (n.type !== 'VariableDeclarator' || !n.init) return;
    const id = n.id as AstNode;
    const init = nodeText(p.code, n.init as AstNode);
    if ((n.init as AstNode).type === 'ObjectExpression') objects.set(paramName(id), init);
    if (/^(?:String|Template)Literal$/.test((n.init as AstNode).type)) statements.push({ name: paramName(id), at: n.start!, text: init });
    // Nest binds the request body to a `…Dto` parameter.
    if (!/^(?:(?:req|request|ctx\.request)\.(?:body|query)\b|\w*Dto$)/.test(init)) return;
    if (id.type === 'ObjectPattern') for (const x of (id.properties as AstNode[]) ?? []) fromRequest.add(paramName(x.value as AstNode));
    else fromRequest.add(paramName(id));
  });
  /** `const stmt = db.prepare('INSERT INTO accounts (name, password) ...')` */
  const preparedPasswords = new Set([...p.code.matchAll(/\b(\w+)\s*=\s*(?:await\s+)?[\w.]+\.prepare\(\s*[`'"]\s*INSERT\b[^)]*\bpassword\b/gi)].map((m) => m[1]));
  // `hashKey(md5(password))`: what is stored is the slow hash around the digest.
  const stretched: AstNode[] = [];
  const isStretched = (n: AstNode) => stretched.some((a) => a.start! <= n.start! && a.end! >= n.end!);
  walkAst(p.ast, (n) => {
    if (n.type === 'CallExpression') {
      const callee = nodeText(p.code, n.callee as AstNode);
      const [first, second, third] = args(n);
      if (/bcrypt|argon2|scrypt|pbkdf2/i.test(callee) || project.hashing.has(callee.split('.').pop()!)) stretched.push(...args(n).filter((a) => !/^(?:Object|Array)Expression$|Function/.test(a.type)));
      const options = third?.type === 'Identifier' ? objects.get(String(third.name)) : third?.type === 'ObjectExpression' ? uncommented(nodeText(p.code, third)) : undefined;
      if (/^(?:jwt|jsonwebtoken)\.sign$/i.test(callee) && first && second && (!third || /Function/.test(third.type) || (options !== undefined && !/expiresIn|\.\.\./.test(options)))) {
        const payload = first.type === 'Identifier' ? objects.get(String(first.name)) ?? (project.expires ? undefined : '') : first.type === 'ObjectExpression' ? nodeText(p.code, first) : first.type === 'MemberExpression' && !project.expires ? '' : undefined;
        if (payload !== undefined && !/\bexp\b|\.\.\./.test(payload)) report(p, 'BE-JWT-NO-EXPIRY', n, out);
      }
      if ((/^(?:md5|sha1)$/i.test(callee) && first && /passw|\bpwd\b/i.test(nodeText(p.code, first))) ||
        (/createHash\(\s*['"](?:md5|sha-?1)['"]\s*\)\.update$/i.test(callee) && first && /passw|\bpwd\b/i.test(nodeText(p.code, first)))) {
        if (!isStretched(n)) report(p, 'BE-WEAK-PASSWORD-HASH', n, out);
      }
      // One round of SHA-2 over nothing but the password: fast to guess, and equal passwords share a digest.
      if (/createHash\(\s*['"]sha-?(?:224|256|384|512)['"]\s*\)\.update$/i.test(callee) && first && /^(?:\w+\.)*(?:\w*[Pp]assword|passwd|pwd|pass)$/.test(nodeText(p.code, first)) && !salted(n)) {
        report(p, 'BE-WEAK-PASSWORD-HASH', n, out);
        Object.assign(out[out.length - 1], { confidence: 'Medium', verificationStatus: 'Needs Review' });
      }
      const method = getMemberName(n.callee as AstNode) ?? '';
      if (/^(?:create|insert|insertOne|insertMany|save|register)$/.test(method) && first?.type === 'ObjectExpression' && unhashed(n) && !/service/i.test(callee) && !hashesInside(callee, method)) {
        // Prisma wraps the row in `data`.
        const data = (first.properties as AstNode[]).find((x) => x.type === 'ObjectProperty' && keyName(x) === 'data')?.value as AstNode | undefined;
        storedPassword(data?.type === 'ObjectExpression' ? data : first);
      }
      // A salted hash can't be searched for, so a lookup by password finds the password itself.
      if (!project.protects && unhashed(n) && /^(?:find(?:One|First|Unique|All|Many|By|OneBy|AndCountAll)?|find_one|count(?:Documents)?|exists|where|getOne)$/.test(method)) {
        for (const a of args(n)) if (a.type === 'ObjectExpression') {
          const where = (a.properties as AstNode[]).find((x) => x.type === 'ObjectProperty' && keyName(x) === 'where')?.value as AstNode | undefined;
          for (const x of ((where?.type === 'ObjectExpression' ? where : a).properties as AstNode[]) ?? []) {
            if (x.type === 'ObjectProperty' && /^(?:password|passwd|pwd)$/i.test(keyName(x)) && /(?:^|\.)(?:password|passwd|pwd|pass)$/i.test(nodeText(p.code, x.value as AstNode))) report(p, 'BE-CLEARTEXT-PASSWORD', x, out);
          }
        }
      }
      // `run(sql, name, password)` binds the values one by one.
      const values = second?.type === 'ArrayExpression' ? ((second.elements as (AstNode | null)[]) ?? []) : project.protects ? [] : args(n).slice(1);
      if (first && unhashed(n) && (/^[`'"]\s*INSERT\b[^)]*\bpassword\b/i.test(sqlOf(first)) || (!project.protects && method === 'run' && preparedPasswords.has(callee.replace(/\.run$/, '')))) && (method === 'run' && preparedPasswords.has(callee.replace(/\.run$/, '')) ? args(n) : values).some((v) => !!v && /(?:^|\.)(?:password|passwd|pwd)(?:\s*(?:\|\||\?\?)\s*(?:''|""|null))?$/i.test(nodeText(p.code, v)))) report(p, 'BE-CLEARTEXT-PASSWORD', n, out);
      // `... WHERE name = ? AND password = ?` with the password as it was typed: the table holds it in the clear.
      if (first && unhashed(n) && /^[`'"]\s*SELECT\b[\s\S]*\bWHERE\b[\s\S]*\bpassword\s*=\s*(?:\?|\$\d)/i.test(sqlOf(first)) && values.some((v) => !!v && (fromClient(v) || !project.protects) && /(?:^|\.)(?:password|passwd|pwd)$/i.test(nodeText(p.code, v)))) report(p, 'BE-CLEARTEXT-PASSWORD', n, out);
    }
    if (!project.protects && (n.type === 'TemplateLiteral' || n.type === 'BinaryExpression') && unhashed(n) && writesPasswordIntoSql(nodeText(p.code, n))) report(p, 'BE-CLEARTEXT-PASSWORD', n, out);
    if (n.type === 'AssignmentExpression' && unhashed(n) && /\.(?:password|passwd|pwd)$/i.test(nodeText(p.code, n.left as AstNode)) && fromClient(n.right as AstNode) && !/^(?:req|request|this)\./.test(nodeText(p.code, n.left as AstNode))) report(p, 'BE-CLEARTEXT-PASSWORD', n, out);
    if (n.type === 'BinaryExpression' && unhashed(n) && /^[!=]==?$/.test(String(n.operator))) {
      const sides = [n.left as AstNode, n.right as AstNode];
      const stored = (v: AstNode) => /^(?!(?:req|request|body|this)\b)\w+(?:\[0\])?\.(?:password|passwd|pwd)$/i.test(nodeText(p.code, v));
      if (sides.some(stored) && sides.some((v) => fromClient(v) || /^(?:password|passwd|pwd)$/.test(nodeText(p.code, v)))) report(p, 'BE-CLEARTEXT-PASSWORD', n, out);
    }
    if (!project.hashes && (n.type === 'StringLiteral' || n.type === 'TemplateLiteral') && /\bCREATE\s+TABLE\b[\s\S]*\b(?:password|passwd)\s+(?:TEXT|VARCHAR|CHAR)\b/i.test(nodeText(p.code, n))) report(p, 'BE-CLEARTEXT-PASSWORD', n, out);
    if (!project.hashes && !project.hooks) storedColumn(n);
    // Card security codes may not be kept after authorisation, hashed or not.
    if ((n.type === 'StringLiteral' || n.type === 'TemplateLiteral') && /\b(?:INSERT\s+INTO|CREATE\s+TABLE)\b[\s\S]*\b(?:cvv2?|cvc2?)\b/i.test(nodeText(p.code, n))) report(p, 'BE-CARD-DATA-STORAGE', n, out);
    if (n.type === 'ObjectProperty' && /^(?:cvv2?|cvc2?)$/i.test(keyName(n)) && /^(?:String|Number|\{\s*type\s*:)/.test(nodeText(p.code, n.value as AstNode)) && /\bSchema\b|\.define\(/.test(p.code)) report(p, 'BE-CARD-DATA-STORAGE', n, out);
    if (n.type === 'NewExpression' && unhashed(n) && /^[A-Z]/.test(nodeText(p.code, n.callee as AstNode)) && args(n)[0]?.type === 'ObjectExpression') storedPassword(args(n)[0]);
    // Writing who the user is into a session that keeps its id is a login, whatever the handler looks like.
    if (!project.regenerates && n.type === 'AssignmentExpression' &&
      /^(?:(?:req|request|ctx|context)\.)?session\.(?:user(?:_?[Ii]d|[Nn]ame)?|account(?:_?[Ii]d)?|authenticated|isAuthenticated|logged|logged_?[Ii]n|isLoggedIn)$/.test(nodeText(p.code, n.left as AstNode)) &&
      !/^(?:null|undefined|false|0|''|"")$|session\./.test(nodeText(p.code, n.right as AstNode))) {
      report(p, 'BE-SESSION-FIXATION', n, out);
    }
  });
  /** A model with a password, in a project that hashes nothing and leaves sign-in to no service. */
  function storedColumn(n: AstNode) {
    const callee = n.type === 'CallExpression' || n.type === 'NewExpression' ? nodeText(p.code, n.callee as AstNode) : '';
    const model = /(?:^|\.)(?:define|init|(?:sqlite|pg|mysql)Table)$/.test(callee) || /(?:^|\.)Schema$/.test(callee) ? args(n).find((a) => a.type === 'ObjectExpression') : undefined;
    const field = (model?.properties as AstNode[] | undefined)?.find((x) => x.type === 'ObjectProperty' && /^(?:password|passwd|pwd)$/i.test(keyName(x)));
    if (field && /\b(?:String|STRING|TEXT|text|varchar)\b/.test(nodeText(p.code, field.value as AstNode))) report(p, 'BE-CLEARTEXT-PASSWORD', field, out);
    if (n.type === 'ClassProperty' && /^(?:password|passwd|pwd)$/i.test(keyName(n)) && ((n.decorators as AstNode[]) ?? []).some((d) => /^@(?:Column|Property|Prop)\b/.test(nodeText(p.code, d)))) report(p, 'BE-CLEARTEXT-PASSWORD', n, out);
  }
  /** `query.link.create({ password })` where the project's own `create` hashes it. ORM models and clients are not that. */
  function hashesInside(callee: string, method: string): boolean {
    const receiver = callee.split('.').slice(-2)[0];
    return callee.includes('.') && /^[a-z]/.test(receiver) && !/^(?:prisma|db|knex|orm)\b/.test(callee) && project.hashing.has(method);
  }
  function fromClient(v: AstNode): boolean {
    return /^(?:req|request|ctx\.request)\.(?:body|query)\./.test(nodeText(p.code, v)) || (v.type === 'Identifier' && fromRequest.has(String(v.name)));
  }
  function storedPassword(object: AstNode) {
    for (const x of (object.properties as AstNode[]) ?? []) {
      if (x.type !== 'ObjectProperty' || !/^(?:password|passwd|pwd)$/i.test(keyName(x))) continue;
      if (fromClient(x.value as AstNode)) report(p, 'BE-CLEARTEXT-PASSWORD', x, out);
    }
  }
}

/** Cookies written by hand, and session middleware that never marks its cookie Secure. */
function cookieSettings(p: Parsed, out: RawDetection[]) {
  const sessionName = /\b(\w+)\s*(?:=\s*require\(\s*|from\s+)['"](?:express-session|cookie-session|client-sessions)['"]/.exec(p.code)?.[1];
  const literals = new Map<string, AstNode>();
  const counted = new Map<string, AstNode>();
  const clientChosen = new Set<string>();
  walkAst(p.ast, (n) => {
    if (n.type !== 'VariableDeclarator' || !n.init) return;
    const [name, init] = [paramName(n.id as AstNode), n.init as AstNode];
    if (init.type === 'ObjectExpression') literals.set(name, init);
    // `String(next++)`, `counter++`, `(next += 1).toString()`: the next visitor's id is this one plus one.
    if (/^(?:String\(|\(|`\$\{)?\s*(?:\+\+\s*[\w$.]+|[\w$.]+\s*(?:\+\+|\+=\s*1))\s*(?:\)|\}`)?(?:\.toString\(\w*\))?$/.test(nodeText(p.code, init))) counted.set(name, n);
    if (/\breq(?:uest)?\.(?:query|body|params|headers|cookies)\b/.test(nodeText(p.code, init))) clientChosen.add(name);
  });
  const property = (o: AstNode, name: string) => (o.properties as AstNode[]).find((x) => x.type === 'ObjectProperty' && keyName(x) === name)?.value as AstNode | undefined;
  const spreads = (o: AstNode) => (o.properties as AstNode[]).some((x) => x.type === 'SpreadElement');
  const flagOff = (o: AstNode) => ['secure', 'httpOnly'].some((k) => { const v = property(o, k); return v?.type === 'BooleanLiteral' && v.value === false; });
  walkAst(p.ast, (n) => {
    if (n.type !== 'CallExpression') return;
    const callee = nodeText(p.code, n.callee as AstNode);
    const [first, second] = args(n);
    if (sessionName && callee === sessionName && first?.type === 'ObjectExpression') {
      // The package name is public: `session({ secret: pkg.name })`.
      const secret = property(first, 'secret');
      const owner = secret?.type === 'MemberExpression' && /^(?:name|version|description|author)$/.test(getMemberName(secret) ?? '') ? paramName(secret.object as AstNode) : '';
      if (owner && new RegExp(`\\b${owner}\\s*(?:=\\s*require\\(\\s*|from\\s+)['"][^'"]*package\\.json['"]`).test(p.code)) report(p, 'SEC-HARDCODED-CREDENTIAL', secret!, out);
      // Whatever stands here signs the cookies, so `my_secret_key` is no placeholder.
      if (secret?.type === 'StringLiteral' && !isNotShipped(p.file.path)) report(p, 'SEC-HARDCODED-CREDENTIAL', secret, out);
      const cookie = property(first, 'cookie');
      const literal = cookie?.type === 'Identifier' ? literals.get(String(cookie.name)) : cookie;
      // A cookie object built elsewhere, or a spread, cannot be judged here.
      if (!spreads(first) && (!cookie || (literal?.type === 'ObjectExpression' && !spreads(literal) && (!property(literal, 'secure') || flagOff(literal))))) {
        report(p, 'BE-INSECURE-COOKIE', n, out);
      }
    } else {
      // `register(fastifySession, { cookie: { secure: false } })`
      const options = args(n).find((a) => a.type === 'ObjectExpression' && property(a, 'cookie'));
      const cookie = options && property(options, 'cookie');
      if (cookie?.type === 'ObjectExpression' && flagOff(cookie)) report(p, 'BE-INSECURE-COOKIE', cookie, out);
    }
    if (/\.(?:cookie|setCookie)$/.test(callee) && /^(?:res|response|reply|this\.getResponse\(\w*\))\./.test(callee) && first && second) {
      const name = getStringValue(first) ?? nodeText(p.code, first);
      const options = args(n)[2];
      const sequential = second.type === 'Identifier' ? counted.get(String(second.name)) : undefined;
      if (sequential && /sess|token|auth|^sid$/i.test(name)) report(p, 'BE-PREDICTABLE-SESSION-ID', sequential, out);
      const literal = options?.type === 'Identifier' ? literals.get(String(options.name)) : options;
      if (!/csrf|xsrf/i.test(name) && literal?.type === 'ObjectExpression' &&
        (flagOff(literal) || (/sess|token|auth|jwt|^sid$/i.test(name) && clientChosen.has(nodeText(p.code, property(literal, 'httpOnly')))) || (/sess|token|auth|jwt|^sid$/i.test(name) && !property(literal, 'httpOnly') && !spreads(literal) && !/^(?:''|""|null)$/.test(nodeText(p.code, second))))) {
        report(p, 'BE-INSECURE-COOKIE', n, out);
      }
    }
    if (/\.(?:setHeader|header|set)$/.test(callee) && first && /^set-cookie$/i.test(getStringValue(first) ?? '') && second) {
      const value = nodeText(p.code, second);
      if (/^[`'"](?:token|session|sid|auth|jwt)\w*=(?!;)/i.test(value) && !/httponly/i.test(value)) report(p, 'BE-INSECURE-COOKIE', n, out);
    }
  });
}

// --- Templates ---

const DOM_SOURCE = /\blocation\.(?:hash|search|href|pathname)\b|\bdocument\.(?:URL|documentURI|referrer)\b|\bURLSearchParams\b|\bevent\.data\b/;
export const SANITIZED = /sanitiz|purify|escape|encode(?:URI|HTML)|htmlentities/i;
const LITERAL = /^(?:StringLiteral|NumericLiteral|BooleanLiteral|NullLiteral)$/;

/** The non-literal operands of a concatenation, template or conditional, and the literal text around them. */
export function markupParts(n: AstNode, values: AstNode[], text: string[]) {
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
  } else {
    // `rows.map((r) => `<li>${r.name}</li>`).join('')`: the pieces are what the callback gives back.
    const mapped = n.type === 'CallExpression' && getMemberName(n.callee as AstNode) === 'join' ? (n.callee as AstNode).object as AstNode : undefined;
    const each = mapped?.type === 'CallExpression' && getMemberName(mapped.callee as AstNode) === 'map' ? args(mapped)[0] : undefined;
    const body = each && isFunction(each) ? each.body as AstNode : undefined;
    const piece = body?.type === 'BlockStatement' ? ((body.body as AstNode[]).find((x) => x.type === 'ReturnStatement')?.argument as AstNode | undefined) : body;
    if (piece) markupParts(piece, values, text);
    else if (!LITERAL.test(n.type)) values.push(n);
  }
}

/** HTML assembled around a value that is neither encoded nor a number. */
function isDynamicMarkup(code: string, n: AstNode): boolean {
  const values: AstNode[] = [];
  const text: string[] = [];
  markupParts(n, values, text);
  return /<\/?[a-z][\w-]*[\s>\/]/i.test(text.join(' ')) && values.some((v) => {
    const source = nodeText(code, v);
    // `$('<div/>').text(value).html()` is jQuery's own way of encoding.
    return !/\.text\([\s\S]+\)\.html\(\)$/.test(source) && !SANITIZED.test(source) && !/\.length\b|^(?:Number|parseInt|parseFloat|Math\.\w+)\b/.test(source);
  });
}

/** Fields express-validator encodes on the way in, which templates may then print as they are. */
function escapedFields(files: IngestedFile[]): Set<string> {
  const names = new Set<string>();
  for (const f of files) {
    if (!f.content.includes('express-validator')) continue;
    for (const m of f.content.matchAll(/\b(?:body|check|sanitizeBody)\(\s*['"](\w+)['"](?:(?!\b(?:body|check|sanitizeBody)\()[\s\S]){0,400}?\.escape\(\)/g)) names.add(m[1]);
  }
  return names;
}

function templateDetections(file: IngestedFile, path: string, nunjucks: boolean, escaped: Set<string>, markup: MarkupSafety, origins: EjsOrigins): RawDetection[] {
  const out: RawDetection[] = [];
  const lineAt = (index: number) => file.content.slice(0, index).split('\n').length;
  if (path.endsWith('.svelte') || path.endsWith('.vue')) {
    // Names the script assigns from a sanitizer: `$: safe = DOMPurify.sanitize(x)`.
    const clean = new Set([...file.content.matchAll(/(?:\b(?:const|let|var)\s+|\$:\s*)(\w+)\s*=[^;\n]*(?:sanitiz|purify|escape)/gi)].map((m) => m[1]));
    for (const m of file.content.matchAll(path.endsWith('.vue') ? /\bv-html\s*=\s*"([^"]+)"/g : /\{@html\s+([^}]+)\}/g)) {
      const expr = m[1].trim();
      if (/^(?:'[^']*'|"[^"]*")$/.test(expr) || SANITIZED.test(expr) || clean.has(expr.replace(/\.value$/, ''))) continue;
      // The loop that names the value: `v-for="(row, i) in rows"`.
      const loops = [...file.content.slice(0, m.index).matchAll(/\bv-for\s*=\s*"\(?\s*(\w+)[^"]*?\)?\s+(?:in|of)\s+([^"]+)"/g)].map((l): [string, string] => [l[1], l[2]]).filter(([item]) => new RegExp(`\\b${item}\\b`).test(expr)).slice(-1);
      if (markup.isSafeExpression(file, expr, loops)) continue;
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
      // Counters are numbers, and a validator's `error.msg` is the project's own text.
      const last = /^\s*(?:[\w$]+\.)*([\w$]+)\s*$/.exec(expr)?.[1] ?? '';
      // As in EJS, a view helper that builds markup is not judged; markdown renderers and string methods still print their input.
      if (!last && /^\s*(?!marked|markdown|md\b|String)[a-z]\w*\(/.test(expr) && !/\)\s*\+|\+\s*[A-Za-z_$]/.test(expr)) continue;
      if (/(?:_c|C|^c)ount$/.test(last) || /^\s*err(?:or)?\.msg\s*$/.test(expr) || escaped.has(last)) continue;
      if (/[A-Za-z_$]/.test(expr) && !SANITIZED.test(expr) && !/^\s*JSON\.stringify\(/.test(expr)) flag(m.index);
    }
    return out;
  }
  if (/\.(?:hbs|handlebars|marko)$/i.test(path)) {
    // `{{{value}}}`, `{{&value}}` and Marko's `$!{value}` print raw. A layout's body and helper calls are already markup.
    if (!/mail/i.test(path)) {
      for (const m of file.content.matchAll(/\{\{\{\s*([\w.@/[\]]+)\s*\}\}\}|\{\{&\s*([\w.@/[\]]+)\s*\}\}|\$!\{([^}\n]+)\}/g)) {
        const expr = m[1] ?? m[2] ?? m[3];
        if (!SANITIZED.test(expr) && !/^(?:@|body$|content$|yield$|(?:config|settings|site)\.)|json|(?:html|markup)$/i.test(expr)) flag(m.index);
      }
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
  if (!path.endsWith('.ejs') && file.content.includes('<%-')) out.push(...findEjsUnescapedOutput(file, origins));
  if (nunjucks) {
    for (const m of file.content.matchAll(/\{\{[^{}]*\|\s*safe\b[^{}]*\}\}/g)) {
      // `| safe | url_encode` encodes after all; inside `onclick="..."` the quote it leaves alone still ends the string.
      const encoded = /\|\s*safe\s*\|(?:[^{}]*\|)?\s*(?:url_?encode|escape|e)\s*\}\}$/.test(m[0]) && !/\bon\w+\s*=\s*(?:"[^"]*|'[^']*)$/.test(file.content.slice(file.content.lastIndexOf('<', m.index), m.index));
      if (!encoded && !SANITIZED.test(m[0]) && !/\b(?:tojson|dump)\b|^\{\{\s*['"]/.test(m[0])) report({ file, path, ast: { type: 'File' }, code: file.content }, 'FE-RAW-HTML-TEMPLATE', { type: 'File' }, out, lineAt(m.index));
    }
  }
  for (const m of file.content.matchAll(/<script\b(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)) {
    if (!DOM_SOURCE.test(m[1]) && !/innerHTML|outerHTML|\.(?:append|prepend|html|after|before)\s*\(|document\.write/.test(m[1])) continue;
    // Server template tags inside the script are not JavaScript; keep the line numbers.
    const script = withoutServerTags(m[1]);
    const scriptPath = `${file.path}.${m.index}.js`;
    const ast = parseSourceAst(script, scriptPath);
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
      if (navigates || (inner && isTainted(inner.map((a) => nodeText(script, a)).join(' ')) && !inner.every((a) => markup.isSafe(scriptPath, script, a))) || [...(inner ?? []), ...inserted].some((a) => isDynamicMarkup(script, a) && !markup.isSafe(scriptPath, script, a))) report({ file, path, ast, code: m[1] }, 'FE-RAW-HTML-TEMPLATE', n, out, offset + nodeLine(n));
    });
  }
  return out;
}

/** Everything put into a variable of the function around `at`. */
function builtInside(p: Parsed, at: AstNode, name: string): AstNode[] {
  let around: AstNode = p.ast;
  walkAst(p.ast, (n) => { if (isFunction(n) && n.start! <= at.start! && n.end! >= at.end! && n.start! >= around.start!) around = n; });
  const parts: AstNode[] = [];
  walkAst(around, (n) => {
    const target = (n.type === 'AssignmentExpression' ? n.left : n.type === 'VariableDeclarator' ? n.id : null) as AstNode | null;
    const value = (n.type === 'AssignmentExpression' ? n.right : n.init) as AstNode | undefined;
    if (target?.type === 'Identifier' && target.name === name && value) parts.push(value);
  });
  return parts;
}

/** `$sce.trustAsHtml(value)` turns Angular's sanitizer off, and a project component that assigns a prop to `innerHTML` is raw HTML wherever it is used. */
function rawHtmlEscapes(files: Parsed[], out: RawDetection[], markup: MarkupSafety) {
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
  // Named DOM setters are skipped where they are written, so the call that hands them markup is reported.
  const setters = new Set<string>();
  for (const p of files) {
    for (const m of p.code.matchAll(/\b(\w*[hH]tml\w*)\s*(?:[:=]\s*function\s*\w*\s*)?\(\s*(?:\w+\s*,\s*)?(\w+)\s*\)\s*\{[^}]*\.innerHTML\s*=\s*(\w+)/g)) if (m[2] === m[3]) setters.add(m[1]);
  }
  const raw = (p: Parsed, value: AstNode | undefined) => !!value && !LITERAL.test(value.type) && !SANITIZED.test(nodeText(p.code, value))
    && !(value.type === 'TemplateLiteral' && !(value.expressions as AstNode[]).length) && !markup.isSafe(p.file.path, p.code, value);
  for (const p of files) {
    // A jQuery plugin copied into the project, not the project's own page.
    const library = /\$\.fn\.\w+\s*=|\bjQuery\.fn\b|\$\s*=\s*jQuery\b|\bundefined\s*\)\s*\{|\bCopyright\b|@licen[sc]e|^\s*\/\*!/i.test(p.code);
    walkAst(p.ast, (n) => {
      if (n.type === 'CallExpression' && getMemberName(n.callee as AstNode) === 'trustAsHtml' && raw(p, args(n)[0])) report(p, 'FE-RAW-HTML-TEMPLATE', n, out);
      if (n.type === 'CallExpression' && setters.has(getMemberName(n.callee as AstNode) ?? '') && args(n).some((a) => (isDynamicMarkup(p.code, a) && !markup.isSafe(p.file.path, p.code, a)) || (DOM_SOURCE.test(nodeText(p.code, a)) && !SANITIZED.test(nodeText(p.code, a))))) report(p, 'FE-RAW-HTML-TEMPLATE', n, out);
      // `$('#list').html(rows)`, where `rows += '<td>' + reply[i].name` a few lines up.
      if (!library && n.type === 'CallExpression' && /^(?:html|append|prepend|after|before|replaceWith)$/.test(getMemberName(n.callee as AstNode) ?? '') && /^(?:\$|jQuery\b)/.test(nodeText(p.code, (n.callee as AstNode).object as AstNode))
        && args(n).some((a) => (a.type === 'Identifier' ? builtInside(p, n, String(a.name)) : [a]).some((part) => isDynamicMarkup(p.code, part) && !markup.isSafe(p.file.path, p.code, part)))) report(p, 'FE-RAW-HTML-TEMPLATE', n, out);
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

/** Names of project functions that hash what they are given before they store it. */
function hashingFunctions(files: Parsed[]): ReadonlySet<string> {
  const names = new Set<string>();
  for (const p of files) {
    if (!/bcrypt|argon2|scrypt|pbkdf2|hashPassword/i.test(p.code)) continue;
    walkAst(p.ast, (n) => {
      const name = n.type === 'FunctionDeclaration' || n.type === 'VariableDeclarator' && isFunction(n.init as AstNode) ? paramName(n.id as AstNode) : n.type === 'ClassMethod' || n.type === 'ObjectMethod' ? keyName(n) : '';
      if (name && /\b(?:bcrypt|argon2|scrypt|pbkdf2)\w*(?:\.\w+)?\(|\bhashPassword\(/i.test(nodeText(p.code, n))) names.add(name);
    });
  }
  return names;
}

/** `lib/mock/users.ts` imported by a server file is the application's own data, whatever its folder is called. */
function standsIn(path: string, files: IngestedFile[]): boolean {
  const name = /(?:^|\/)(mocks?\/[\w-]+)\.[cm]?[jt]s$/.exec(path)?.[1];
  return !!name && files.some((f) => !isNotShipped(f.path) && f.content.includes(name) && new RegExp(`from\\s+['"][^'"]*/${name}(?:\\.\\w+)?['"]`).test(f.content) && /['"]use server['"]|['"]next\/(?:server|headers)['"]|['"](?:express|fastify|koa)['"]/.test(f.content));
}

export function runJsSecurityRules(files: IngestedFile[], checks: { backend: boolean; frontend: boolean }, markup = new MarkupSafety(files)): RawDetection[] {
  const out: RawDetection[] = [];
  const parsed: Parsed[] = [];
  // `|safe` in a project without Python is Nunjucks or Swig; Python templates have their own rules.
  const nunjucks = !files.some((f) => f.path.endsWith('.py'));
  const escaped = escapedFields(files);
  const origins = new EjsOrigins(files, markup);
  // With strict contextual escaping switched off, `ng-bind-html` prints whatever it is given.
  const bindsRaw = files.some((f) => /\$sceProvider\.enabled\(\s*false\s*\)/.test(f.content));
  const pages: IngestedFile[] = [];
  for (const file of files) {
    const path = file.path.replace(/\\/g, '/');
    if (isNotShipped(path) && !standsIn(path, files)) continue;
    if (checks.frontend && /\.(?:svelte|vue|html?|ejs|pug|jade|hbs|handlebars|marko)$/i.test(path)) {
      out.push(...templateDetections(file, path, nunjucks, escaped, markup, origins));
      inlineWindowMessages(file, path, out);
      if (/<%-\s*JSON\.stringify/.test(file.content)) pages.push(file);
      if (bindsRaw) {
        for (const m of file.content.matchAll(/\bng-bind-html\s*=\s*"[\w.$]+"/g)) report({ file, path, ast: { type: 'File' }, code: file.content }, 'FE-RAW-HTML-TEMPLATE', { type: 'File' }, out, file.content.slice(0, m.index).split('\n').length);
      }
    }
    if (!JS_FILE.test(path) || file.content.split('\n').some((l) => l.length > 5000)) continue;
    const ast = parseSourceAst(file.content, file.path);
    if (ast) parsed.push({ file, path, ast, code: file.content });
  }
  if (checks.frontend) {
    rawHtmlEscapes(parsed, out, markup);
    if (pages.length) {
      const views = viewLocals(parsed);
      for (const file of pages) jsonInScript(file, file.path.replace(/\\/g, '/'), views, out);
    }
    // Inline handlers in script files are judged by the Layer 2 AST pass.
    for (const p of parsed) windowMessages(p, out, false);
  }
  if (checks.backend) {
    graphqlSecrets(files.filter((f) => !isNotShipped(f.path)), out);
    openInspector(files, out);
  }
  if (parsed.length === 0 || !checks.backend) return out;
  missingAuthorization(parsed, collectDeclarations(parsed), out);
  unguardedControllers(parsed, out);
  const project = {
    hashing: hashingFunctions(parsed),
    // cookie-session keeps the whole session in the signed cookie: there is no id on the server for anyone to plant.
    regenerates: parsed.some((p) => /\.regenerate\s*\(|\bpassport\b/.test(p.code)) ||
      (parsed.some((p) => /['"]cookie-session['"]/.test(p.code)) && !parsed.some((p) => /['"](?:express-session|client-sessions|koa-session|@fastify\/session)['"]/.test(p.code))),
    hooks: parsed.some((p) => /\.pre\(\s*['"]save|BeforeInsert|beforeCreate|beforeSave|passport-local-mongoose|\$use\(|\$extends\(/.test(p.code)),
    protects: parsed.some((p) => /bcrypt|argon|scrypt|pbkdf|hash_?password|createCipher|encrypt|passport-local-mongoose|\bcreateHash\([^)]*\)\.update\([^)]*passw|(?:sha\d+|md5|hash\w*)\([^)\n]*passw|passw\w*hash/i.test(uncommented(p.code))),
    expires: parsed.some((p) => /\bexp\s*[:=]/.test(p.code)),
    hashes: parsed.some((p) => /bcrypt|argon2|scrypt|pbkdf2|createHmac|createHash|\bmd5\b|\bsha(?:1|256|512)\b|hashPassword|passport-local-mongoose|\.pre\(\s*['"]save|BeforeInsert/i.test(p.code)),
  };
  // A schema that only admits positive amounts, wherever it is declared.
  const positiveAmounts = parsed.some((p) => /(?:amount|quantity)\w*['"]?\s*:\s*[^,\n]*(?:\.positive\(|\.min\(|\.gt\()|@(?:IsPositive|Min)\(/i.test(p.code));
  const hidesPassword = parsed.some((p) => /toJSON(?!\(\)\s*[;,)}\]])[\s\S]{0,300}password|password[\s\S]{0,120}(?:select\s*:\s*false|private\s*:\s*true)|defaultScope[\s\S]{0,300}password/.test(p.code));
  const masked = masksServerErrors(parsed);
  const requestUserIsRecord = !hidesPassword && parsed.some((p) => assignsRecordToRequest(p, hidesPassword));
  const records = accountRecordLeaks(hidesPassword ? [] : parsed);
  logoutKeepsSession(parsed, out);
  const logs = logHelpers(parsed);
  const answers = answerHelpers(parsed);
  const settings = settingsHoldSecrets(parsed);
  const sameSiteSession = sessionCookieIsSameSite(parsed.map((p) => p.file));
  for (const p of parsed) {
    accountRules(p, out, project);
    cookieSettings(p, out);
    htmlOutputRules(p, out);
    unguardedResolvers(p, out);
    massAssignment(p, out);
    logging(p, out, logs, settings);
    exposure(p, out, { hidesPassword, requestUserIsRecord, masksServerErrors: masked, answers });
    if (!hidesPassword) records.check(p, (n) => { if (!out.some((d) => d.ruleId === 'BE-USER-RECORD-EXPOSURE' && d.file === p.file.path && d.line === nodeLine(n))) report(p, 'BE-USER-RECORD-EXPOSURE', n, out); });
    selectedPasswords(p, out);
    providedEnvironment(p, out);
    debugSurfaces(p, out);
    accountEnumeration(p, out);
    passwordInQuery(p, out);
    slowValidators(p, out);
    jwtOptions(p, out);
    browserTrust(p, out, sameSiteSession);
    handDecodedJwt(p, out);
    requestRegExp(p, out);
    clientSays(p, out, positiveAmounts);
  }
  accountFlows(parsed, out);
  callerIdentity(parsed, out);
  leaks(parsed, out);
  commonSlips(parsed, files, hidesPassword, out);
  if (!hidesPassword) forwardedAccounts(parsed, (f, n) => report(f as Parsed, 'BE-USER-RECORD-EXPOSURE', n, out));
  return out;
}
