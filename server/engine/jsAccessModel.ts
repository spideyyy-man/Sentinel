/**
 * Every route of the project with the guards that apply to it, wherever they are mounted, and what its
 * handler (helpers included) does and asks. Reported is what stands out inside the project itself: a change
 * nobody guards while its siblings are guarded, a change that never looks at who is calling, an admin page
 * that asks for a sign-in only while the project knows roles.
 */
import { getMemberName, getStringValue, nodeLine, nodeText, walkAst, type AstNode } from './astParser';
import { unwrapTsExpr } from './commandInjectionAnalyzer';
import { classifyRoleCheckText } from './crossFileAuthAnalyzer';
import { buildCodeEvidence } from './evidenceHelper';
import { extendedFinding } from './extendedRules';
import { guardsOfRecords } from './jsFrameworkEntries';
import { MOUNT_GUARD, collectEntryPoints, type EntryKind } from './jsEntryPoints';
import { CALLER, callerUnused, COUNTS_UP, creditsTwice, openRecords, overriddenByClient, picksShownColumns } from './jsOpenRecords';
import { forgottenCaller } from './jsForgottenCaller';
import type { RawDetection } from './layer1ConfigSecrets';
import { findOpenAppFiles } from './openApps';
import { recordOwners, type RecordOwners } from './recordOwners';
import { resolveStaticCallee, type ParsedModule, type ProjectTaintGraph } from './taintGraph';

const ENGINE = 'Layer 3 — Project Route Access Model';
const TEST_PATH = /(?:^|\/)(?:tests?|__tests__|specs?|fixtures?|mocks?|e2e)\/|\.(?:test|spec)\.[cm]?[jt]sx?$/i;
const VERBS = /^(?:get|post|put|patch|delete|all)$/;

const AUTH_NAME = /auth|login|logged|signed|jwt|token|passport|protect|guard|permission|role|admin|owner|acl|credential|restrict|require(?:User|Session)|current_?user|has_?access/i;
const NOT_A_GUARD = /^(?:express\.|bodyParser|cors|helmet|morgan|compression|cookieParser|rateLimit|\w*limiter|multer|upload|validat(?!\w*(?:token|user|session|auth|jwt|login))|sanitiz|json\b|urlencoded|csrf|csurf|logger|session\(|passport\.(?:initialize|session)|cookieSession)|csrf|optional|credentialsRequired\s*:\s*false/i;
const REFUSES = /\b40[13]\b|unauthori[sz]ed|forbidden|not\s*(?:logged|signed|authenticated)|redirect\s*\(|\bthrow\b|\bnext\(\s*(?:new|\w*err|create)|\breject\(|denied|return\s+false/i;
const ROLE_TEST = /(?:\brole|is_?admin|\badmin|is_?staff|is_?super_?user|is_?owner|permissions?|privileges?|scopes?)\w*['"\]]*\s*(?:[=!]==?|\)|\?(?!:)|&&|\|\|)|!\s*[\w.?]*(?:is_?admin|\badmin|is_?staff|is_?owner)\b|roles?\??\.(?:includes|some|indexOf|has)\b|has_?(?:role|permission)|(?:check|require|ensure|assert)\w*(?:Role|Admin|Permission|Owner|Access)|\bcan\(|\bability\b/i;
const PRIVILEGED = /admin|staff|super|owner|moderator|manager|permission|allowed|roles|scope|access|abilit/i;
const OWNER_GUARD = /self\b|owner|member|tenant|sameuser|creator|author(?!i|e)/i;
const OWNER_COMPARE = /(?:owner|user|author|creat(?:or|ed_?by)|tenant|org(?:ani[sz]ation)?|account|customer)\w*(?:\??\.\w+\(?\)?)*\s*[!=]==?\s*[\w.?]*(?:user|caller|me|session|auth|owner|account|viewer|actor|uid)\w*\b|\.equals\(\s*(?:req|request|ctx)/i;
const PUBLIC = /log-?(?:in|out|off)|sign-?(?:in|up|out|on|off)|regist(?:er|ration)|\bo?auth(?:enticate|orize)?\b|saml|\bsso|callback|hook|forg[eo]t|password|verif|confirm|activat|contact(?:-?us)?\/?\s|subscri|newsletter|public|health|\/status\/?\s|\bping|csrf|captcha|token|refresh|setup|install|search|guest|feedback/i;
/** `{ auth: 'none' }` beside the path: left open on purpose, not forgotten. */
const LEFT_OPEN = /\bauth\s*:\s*(?:['"]none['"]|false)|\bpublic\s*:\s*true/;
/** The guard looks its caller up among the administrators, so passing it means being one. */
const LOADS_ADMIN = /\b(?:Admin\w*)\.(?:find(?:ById|One|Unique|ByPk|First)?)\s*\(/;
/** Creating an account is how one gets to sign in. */
const SIGN_UP = /\/(?:users?|accounts?|members?|customers?)$/i;
/** Rows of these tables are gone afterwards, whatever a count says about filling them again. */
const DESTROYS = /\bDROP\s+(?:TABLE|DATABASE)\b|\bTRUNCATE\b|\bDELETE\s+FROM\b|\.(?:deleteMany|dropDatabase|drop|truncate)\s*\(|\bforce\s*:\s*true\b/i;
/** `/populate`, `/seed-db`: creates accounts whose password stands in the source. */
const SEEDS = /(?:^|[/_-])(?:seed|populate|fill|init|setup|bootstrap)\w*(?:[-_/]?(?:db|database|data|users?|all))?\/?$/i;
const SEEDED_ACCOUNT = /\bpassw(?:or)?d\w*['"]?\s*:\s*(?:(?:await\s+)?[\w.]*hash\w*\(\s*)?['"`][^'"`$]+['"`]|INSERT\s+INTO\s+\W?users?\b[^;]*\bpassw\w*[^;]*VALUES\s*\(\s*['"][^;]*['"]/i;
/** A folder whose name says that not everybody may look inside. */
const PRIVATE_FOLDER = /(?:^|[/\\'"`\s,(_])(?:protected|private|confidential|internal|restricted|invoices?|exports?|payslips?|receipts?|statements?|contracts?|medical(?:[-_]?records?)?|kyc)['"`]?\/?$/i;
/** Roles every visitor or customer has say nothing about a section of the site. */
const ORDINARY_ROLE = /^(?:users?|customers?|members?|guests?|students?|patients?|clients?|buyers?|candidates?|employees?|subscribers?|visitors?|public|jwt|local|bearer|basic|session|google|github|facebook|auth\w*|login|api\w*|read\w*|write\w*|v\d+)$/i;
/** A link that carries its own secret is meant for whoever holds it. */
const SECRET_IN_PATH = /[:{]\w*(?:shar(?:e|ing)|token|slug|hash|secret|public|invit|signature)/i;
/** The caller handed to a page for its header, or used only where the address names nobody: neither narrows what is answered. */
const CALLER_VALUE = /^(?:req|request|ctx(?:\.state)?|res\.locals)\??\.(?:session|user)(?:\??\.\w+)*$/;
const CALLER_FALLBACK = /(\b(?:req|request|ctx)\??\.(?:params|query|body)\??\.id\b\)?)\s*(?:\|\||\?\?|\?[^:;\n]*:)\s*(?:req|request|ctx(?:\.state)?)\??\.(?:session|user)(?:\??\.\w+)+/g;
const WIPES = /(?:^|[/_-])(?:reset|clear|wipe|purge|truncate|drop|flush|re-?seed|delete-?all|re-?init\w*)(?:[-_/]?(?:db|database|data|all))?\/?$/i;
const PERSONAL = /(?:^|\/)(?:users?|accounts?|customers?|orders?|invoices?|payments?|messages?|patients?|employees?|transactions?|wallets?)(?:\/|$)/i;
/** Shown to every visitor even when the router is mounted under `/user`. */
const CATALOGUE = /\/(?:products?|items?|articles?|posts?|reviews?|comments?|categor(?:y|ies)|tags?|menus?|books?)(?:\/:\w+)?$/i;
/** What any signed-in visitor may add to somebody else's page. */
const CONTRIBUTION = /\/(?:comments?|repl(?:y|ies)|likes?|favou?rites?|follow|votes?|reactions?)$/i;
const SHARED_GOODS = /product|coupon|discount|voucher|categor|inventory|stock|catalog|promo|price/i;
/** Setup that runs only while there is no account yet closes itself. */
const FIRST_RUN = /count\w*(?:\([^)]*\))?\s*(?:===?|<|>)\s*[01]\b|\b(?:findAny|(?:has|any|isThereA?|no)_?(?:User|Admin|Account)s?\w*)\b/i;
const MCP_REQUEST = /\b\w*[tT]ransport\w*\.(?:handleRequest|handlePostMessage)\(|['"]tools\/call['"]/;
/** Listens on this computer alone, with no option to open it to the network. */
const onlyHere = (code: string) => {
  const hosts = (code.match(/\blisten\([^\n]*|\bhost\w*\s*[:=][^\n]*/gi) ?? []).join(' ');
  return /127\.0\.0\.1|localhost/.test(hosts) && !/0\.0\.0\.0/.test(hosts);
};
/** The password comes from the settings of the tool, not from an account. */
const ONE_PASSWORD = /\b(?:process\.env|config\w*|settings|options)\.\w*(?:passw\w*|PIN)\b/i;
/** Signs that callers are told apart: an account of the caller, a table of users, a token made for one of them. */
const PERSON = /\buser_?id\b|\b(?:req|request|ctx|c|context|session|state|locals)\??\.(?:user|auth|account|member|customer)\b|current_?user|\bjwt\.sign|passport/i;
/** Forms that strangers fill in. */
const INTAKE = /\/(?:contacts?(?:-?us)?|enquir(?:y|ies)|inquir(?:y|ies)|subscribers|leads|submissions)\/?$/i;
const ADMIN_PATH = /(?:^|[/_-])(?:admin|administration|backoffice|back-office|superadmin)(?:[/_-]|$)/i;
const SQL_CHANGE = /\bDELETE\s+FROM\b|\bINSERT\s+(?:OR\s+\w+\s+)?INTO\b|\bUPDATE\s+[\w"'`.$[\]{}]+\s+SET\b|\bDROP\s+TABLE\b|\bTRUNCATE\s+TABLE\b/i;
const CHANGE_CALL = /([\w$.\])]*)\.(?:create(?:One|Many|Table)?|insert\w*|save|destroy|remove|delete(?:One|Many|Table|Item)?|update(?:One|Many|Item)?|upsert|replaceOne|bulkWrite|bulkCreate|putItem|findByIdAnd\w+|findOneAnd\w+|dropDatabase|truncate)\s*\(/g;
const NOT_A_STORE = /session|cache|map\b|set\b|cookie|storage|crypto|headers|params|jwt|token|axios|http|Object$|classList|stripe|schema|\bjoi\b|\bz$|logger/i;
const READ = /\.(?:find\w*|query|execute|select|aggregate|scan|get(?:One|Many|All|By\w+))\s*\(|\bSELECT\s/i;
const CLIENT_KEY = /\b(?:req|request|ctx|ctx\.request|c\.req)\??\.(?:params|query|body|param\()/;

interface Fn { mod: ParsedModule; node: AstNode; owner?: string }
interface Guard { text: string; login: boolean; role: boolean; owner: boolean }
interface Route {
  mod: ParsedModule; node: AstNode; receiver: string; method: string; path: string;
  guards: Guard[]; handler: Fn; name: string; middleware: string;
  /** What the handler and the helpers it calls say, without comments and log lines. */
  text: string; own: string; asks: boolean; blind: boolean; scoped: boolean; mounted: boolean; nest?: AstNode;
  /** Not registered by a call: a Next.js route file, a server action, a GraphQL resolver. */
  kind?: EntryKind;
}
interface Use { mod: ParsedModule; receiver: string; pos: number; prefix: string; guards: Guard[]; targets: string[] }

const isFunction = (n: AstNode | undefined) => !!n && /^(?:FunctionExpression|FunctionDeclaration|ArrowFunctionExpression|ObjectMethod|ClassMethod)$/.test(n.type);
const args = (n: AstNode) => (n.arguments as AstNode[] | undefined) ?? [];
const textOf = (mod: ParsedModule, n: AstNode | undefined | null) => nodeText(mod.file.content, n).trim();
/** From the name on: a class method's node starts at its decorators, and `@UseGuards(...)` is not what the handler does. */
const startOf = (n: AstNode) => (n.type === 'ClassMethod' ? (n.key as AstNode).start : n.start) ?? 0;
const uncommented = (t: string) => t.replace(/\/\*[\s\S]*?\*\/|(?<![:'"\\])\/\/[^\n]*/g, '');
const join = (a: string, b: string) => `/${a}/${b}`.replace(/\/+/g, '/').replace(/(.)\/$/, '$1');

/** `/api/v2/tasks/` -> `tasks`; empty for a path that ends in a parameter. */
const collection = (path: string) => /\/([\w-]+)\/?$/.exec(path)?.[1] ?? path;

function changesData(text: string): boolean {
  if (SQL_CHANGE.test(text)) return true;
  for (const m of text.matchAll(CHANGE_CALL)) if (!NOT_A_STORE.test(m[1])) return true;
  return false;
}

export interface AccessModelResult {
  /** `covers` tells whether a finding of another analysis already names the same route. */
  detections: { finding: RawDetection; covers: (file: string, line: number) => boolean }[];
  /** `file:line` of routes and handlers behind a guard that settles who may act on the record. */
  settled: Set<string>;
  /** `file:line` of routes behind a guard that at least requires a sign-in. */
  guarded: Set<string>;
  /** Handlers every route of which asks for a role: staff may set any field of the record they manage. */
  privileged: { file: string; from: number; to: number }[];
}

export function analyzeRouteAccess(graph: ProjectTaintGraph, owners: RecordOwners = recordOwners(graph.allModules.map((m) => m.file))): AccessModelResult {
  const result: AccessModelResult = { detections: [], settled: new Set(), guarded: new Set(), privileged: [] };
  const mods = graph.allModules.filter((m) => !TEST_PATH.test(m.file.path));
  const code = mods.map((m) => m.file.content).join('\n');

  // `controller.user.update`: a name that exists once in the project names that function.
  const byName = new Map<string, Fn[]>();
  /** Guards that are the result of a call or a list: `const signedIn = [authenticate(), gate]`, `Guards.edit = allow('edit')`. */
  const made = new Map<string, { mod: ParsedModule; node: AstNode }[]>();
  const keep = (mod: ParsedModule, name: string | null, value: AstNode | undefined) => {
    if (!name || !value || !/^(?:CallExpression|ArrayExpression)$/.test(value.type) || /^(?:await\s+|new\s+)?[\w.]*(?:require|Router|express|Hono|Koa|fastify)\s*\(/i.test(textOf(mod, value))) return;
    made.set(name, [...(made.get(name) ?? []), { mod, node: value }]);
  };
  for (const mod of mods) {
    const fns = [...mod.functionsByName.values(), ...[...mod.methodsByOwner.values()].flatMap((m) => [...m.values()])];
    for (const f of fns) {
      const known = byName.get(f.name) ?? [];
      known.push({ mod, node: f.node, owner: f.ownerObject });
      byName.set(f.name, known);
    }
    // `const remove = asyncHandler(async (req, res) => ...)`, `exports.remove = catchAsync(...)`
    for (const stmt of ((mod.ast.type === 'File' ? (mod.ast.program as AstNode) : mod.ast).body as AstNode[]) ?? []) {
      const at = stmt.type === 'ExportNamedDeclaration' && stmt.declaration ? (stmt.declaration as AstNode) : stmt;
      const pairs = at.type === 'VariableDeclaration' ? (at.declarations as AstNode[]).map((d) => [d.id, d.init])
        : at.type === 'ExpressionStatement' && (at.expression as AstNode).type === 'AssignmentExpression' ? [[(at.expression as AstNode).left, (at.expression as AstNode).right]] : [];
      for (const [left, value] of pairs as [AstNode, AstNode | undefined][]) {
        // `Guards.edit = (req, res, next) => ...` belongs to no owner the graph indexes.
        const inner = value?.type === 'CallExpression' ? args(value).find((a) => isFunction(a)) : left.type === 'MemberExpression' && isFunction(value) ? value : undefined;
        const name = left.type === 'Identifier' ? String(left.name) : getMemberName(left);
        if (inner && name && !byName.get(name)?.some((f) => f.node === inner)) byName.set(name, [...(byName.get(name) ?? []), { mod, node: inner }]);
        keep(mod, name, value);
      }
    }
    // A list of guards set up inside the function that builds the application.
    if (/=\s*\[/.test(mod.file.content) && /\.use\s*\(/.test(mod.file.content)) walkAst(mod.ast, (n) => {
      const init = n.type === 'VariableDeclarator' ? (n.init as AstNode | undefined) : undefined;
      if (init?.type === 'ArrayExpression' && (n.id as AstNode).type === 'Identifier' && !made.get(String((n.id as AstNode).name))?.some((m) => m.node === init)) keep(mod, String((n.id as AstNode).name), init);
    });
  }
  const madeBy = (mod: ParsedModule, expr: AstNode) => {
    const plain = expr.type === 'Identifier';
    const name = plain ? String(expr.name) : expr.type === 'MemberExpression' ? getMemberName(expr) : null;
    const found = (name && made.get(name)) || [];
    const from = mod.imports.get(/^\w+/.exec(textOf(mod, expr))?.[0] ?? '')?.targetFilePath ?? mod.file.path;
    const near = found.filter((f) => f.mod.file.path === from);
    return near.length === 1 ? near[0] : !plain && found.length === 1 ? found[0] : null;
  };
  const resolve = (mod: ParsedModule, callee: AstNode | undefined, owner?: string, loose = false): Fn | null => {
    const hit = resolveStaticCallee(graph, mod, callee, owner);
    if (hit) return { mod: hit.targetMod, node: hit.fn.node, owner: hit.fn.ownerObject };
    if (!callee) return null;
    const plain = callee.type === 'Identifier' ? String(callee.name) : null;
    const name = plain ?? getMemberName(callee);
    if (!name) return null;
    if (!loose && !/service|repo|dao|controller|helper|manager|auth/i.test(textOf(mod, callee.object as AstNode))) return null;
    const found = byName.get(name);
    if (!found || (found.length === 1 && !plain)) return found?.[0] ?? null;
    const from = mod.imports.get(/^\w+/.exec(textOf(mod, callee))?.[0] ?? '')?.targetFilePath ?? mod.file.path;
    const near = found.filter((f) => f.mod.file.path === from);
    // One function may be listed under two owners.
    return near.length && near.every((f) => f.node === near[0].node) ? near[0] : null;
  };

  // Properties the project itself puts on the request (`req.member = ...`) identify the caller as `req.user` does.
  const populated = new Set(['user', 'session', 'auth', 'account', 'currentUser', 'userId', 'principal', 'identity', 'isAuthenticated', 'cookies', 'signedCookies', 'token', 'decoded']);
  for (const m of code.matchAll(/\b(req|request|ctx\.state|ctx|res\.locals)(?:\s+as\s+\w+\))?\.(\w+)\s*=(?!=)([^\n;]{0,80})/g)) {
    const identity = /user|auth|account|member|principal|identity|login|actor|viewer|tenant|staff/i;
    if (identity.test(m[2]) || (m[1] !== 'res.locals' && /user|decode|verif|session|jwt|claims|payload/i.test(m[3]) && !/^(?:body|query|params|files?|url|path|method|status|headers|message|flash|log|id|start\w*)$/.test(m[2]))) populated.add(m[2]);
  }
  const names = [...populated].join('|');
  const ASKS = new RegExp(`\\bc(?:tx|ontext)?\\.(?:get\\(\\s*['"](?:${names})['"]|var\\.(?:${names})\\b)|\\b(?:req|request|ctx|c|context|socket|res)\\)?\\??\\.(?:state\\??\\.|locals\\??\\.|req\\??\\.)?(?:${names})\\b|\\bauthorization\\b|current_?user|getSession|getServerSession|getToken\\(|\\bauth\\(\\)|isAuthenticated|verifyToken|\\b(?:require|ensure|assert)_?\\w*(?:Auth|User|Session|Admin|Login|SignedIn)\\w*\\s*\\(\\s*(?:event|req|request|ctx|context|c)\\b|\\bjwt\\b|api[_-]?key|headers\\??\\.?\\[\\s*['"]x-[\\w-]*(?:token|secret|signature)|(?:compare|verify|check|validate)(?:Sync)?_?(?:Password|\\([^)]*passw)|\\{[^{}]*\\b(?:user|session|auth)\\b[^{}]*\\}\\s*=\\s*(?:req|request|ctx)\\b`, 'i');

  /** What a sign-in helper looks up is about the caller; the route does not send it. */
  const withoutSignIn = (fn: Fn, text: string): string => {
    walkAst(fn.node, (n) => {
      if (n.type !== 'CallExpression' || !CALLER.test(textOf(fn.mod, n.callee as AstNode))) return;
      const helper = resolve(fn.mod, n.callee as AstNode, fn.owner);
      if (helper) text = text.replace(reach(helper, 2).text, () => '');
    });
    return text;
  };
  const cache = new Map<AstNode, { text: string; own: string; blind: boolean }>();
  /** The function's own text plus that of the project functions it calls, two levels down. */
  const reach = (fn: Fn, depth = 3, seen = new Set<AstNode>()): { text: string; own: string; blind: boolean } => {
    if (seen.has(fn.node) || seen.size > 40) return { text: '', own: '', blind: false };
    const known = depth === 3 ? cache.get(fn.node) : undefined;
    if (known) return known;
    seen.add(fn.node);
    const src = fn.mod.file.content;
    const logs: AstNode[] = [];
    const inner: string[] = [];
    let blind = false;
    walkAst(fn.node, (n) => {
      if (n.type !== 'CallExpression' && n.type !== 'OptionalCallExpression') return;
      const callee = n.callee as AstNode;
      if (/^(?:console|\w*[lL]og(?:ger)?|winston)\.\w+$/.test(textOf(fn.mod, callee))) {
        logs.push(n);
        return false;
      }
      if (/\brender$/.test(textOf(fn.mod, callee))) for (const a of args(n)) if (a.type === 'ObjectExpression') for (const p of a.properties as AstNode[]) if (p.type === 'ObjectProperty' && CALLER_VALUE.test(textOf(fn.mod, p.value as AstNode))) logs.push(p);
      const target = depth > 0 ? resolve(fn.mod, callee, fn.owner) : null;
      if (target) {
        const deeper = reach(target, depth - 1, seen);
        inner.push(deeper.text);
        blind ||= deeper.blind;
      } else if (args(n).some((a) => a.type === 'Identifier' && /^(?:req|request|ctx|context)$/.test(String(a.name))) &&
        !/upload|multer|next|validat|parse|limit/i.test(textOf(fn.mod, callee))) blind = true;
      return;
    });
    let own = '';
    let at = startOf(fn.node);
    for (const l of logs.filter((x) => x.start! >= at)) {
      own += src.slice(at, l.start!);
      at = l.end!;
    }
    own += src.slice(at, fn.node.end ?? at);
    own = uncommented(own).replace(CALLER_FALLBACK, '$1');
    const out = { text: [own, ...inner].join('\n'), own, blind };
    if (depth === 3) cache.set(fn.node, out);
    return out;
  };

  // The only identity a session of this project can hold is the administrator's.
  const adminsOnly = /\bsession\??\.(?:is)?admin\w*\s*=(?!=)/i.test(code) && !/\bsession\??\.(?:user|member|customer|account|uid|passport)\w*\s*=(?!=)|\b(?:req|request)\.user\b/i.test(code);
  const guardOf = (mod: ParsedModule, expr: AstNode, depth = 0): Guard | null => {
    const set = depth < 3 ? madeBy(mod, expr) : null;
    if (set?.node.type === 'ArrayExpression') {
      const all = ((set.node.elements as AstNode[]) ?? []).filter(Boolean).map((e) => guardOf(set.mod, e, depth + 1)).filter((g): g is Guard => g !== null);
      return all.length ? { text: textOf(mod, expr), login: true, role: all.some((g) => g.role), owner: all.some((g) => g.owner) } : null;
    }
    // `protect = asyncHandler(async (req, res, next) => ...)` is the function inside; `mayEdit = allow((u) => u.canEdit)` is what `allow` returns.
    const factory = set && !args(set.node).some((a) => isFunction(a) && ((a.params as AstNode[]) ?? []).length > 1) ? set : null;
    const call = factory ? ` = ${uncommented(textOf(factory.mod, factory.node)).slice(0, 200)}` : '';
    const text = uncommented(textOf(mod, expr)).slice(0, 200) + call;
    // `(err, req, res, next)` answers after something failed; it lets nobody in or out.
    if (isFunction(expr) && ((expr.params as AstNode[]) ?? []).length === 4) return null;
    const fn = factory ? resolve(factory.mod, factory.node.callee as AstNode, undefined, true)
      : isFunction(expr) ? { mod, node: expr } : resolve(mod, expr.type === 'CallExpression' ? (expr.callee as AstNode) : expr, undefined, true);
    const body = (fn ? reach(fn).text : '') + call;
    const named = !isFunction(expr) && AUTH_NAME.test(text) && !/rout(?:er|es)\b|controller/i.test(text) && !NOT_A_GUARD.test(text);
    const optional = NOT_A_GUARD.test(text) || (call !== '' && NOT_A_GUARD.test(call.slice(3)));
    const login = !optional && (named || (REFUSES.test(body) && ASKS.test(body)));
    if (!login) return null;
    const literal = classifyRoleCheckText(text);
    const inBody = ROLE_TEST.test(body) && !classifyRoleCheckText(body).hasNonPrivilegedRoleOnly && PRIVILEGED.test(body.match(/role[^\n;]{0,80}/i)?.[0] ?? body);
    const role = !literal.hasNonPrivilegedRoleOnly && (literal.hasPrivilegedRole || inBody ||
      (adminsOnly && /\bsession\b/.test(body)) || (LOADS_ADMIN.test(body) && !/\b(?!Admin)[A-Z]\w*\.find(?:ById|One|Unique|ByPk|First)?\s*\(/.test(body)) || /\.(?:can|may|allow)[A-Z]\w*/.test(body) || (/\b403\b/.test(body) && /\b(?:has|check|verify|can)\w*(?:Privilege|Permission)\w*\(/.test(body)) || /\bis_?mod(?![a-z])/i.test(text.replace(/([a-z])(?=[A-Z])/g, '$1_')) ||
      /admin|staff|role|permission|\bcan[A-Z(]|\bacl|policy|moderator|manager|(?:check|has|require)_?(?:access|scope)/i.test(text));
    const owner = OWNER_GUARD.test(text) || (/\b(?:req|request|ctx)\)?\??\.params\b/.test(body) && ASKS.test(body) && OWNER_COMPARE.test(body));
    // `adminCheck.unless({ path })` leaves an unknown set of routes to the weaker guard.
    return { text, login, role: role && !/\.unless\(/.test(text), owner };
  };
  /** `(req, res) => { list(req, res); }`: the function called is the handler. */
  const forwards = (fn: AstNode): AstNode | null => {
    if (!isFunction(fn)) return null;
    const body = fn.body as AstNode;
    const only = body.type === 'BlockStatement' ? ((body.body as AstNode[]).length === 1 ? (body.body as AstNode[])[0] : null) : body;
    let call = (only && /^(?:ExpressionStatement|ReturnStatement)$/.test(only.type) ? (only.expression ?? only.argument) : only) as AstNode | null;
    if (call?.type === 'AwaitExpression') call = call.argument as AstNode;
    const names = ((fn.params as AstNode[]) ?? []).map((p) => String(p.name));
    return call?.type === 'CallExpression' && names.length > 1 && args(call).length > 1 && args(call).every((a, i) => a.type === 'Identifier' && a.name === names[i]) ? (call.callee as AstNode) : null;
  };
  const flat = (list: AstNode[]) => list.flatMap((a) => (a?.type === 'ArrayExpression' ? ((a.elements as AstNode[]) ?? []).filter(Boolean) : a ? [a] : []));

  // --- Collect routes and mounts ---
  const routes: Route[] = [];
  const uses: Use[] = [];
  const privateFolders: { mod: ParsedModule; node: AstNode; receiver: string; prefix: string; own: AstNode[] }[] = [];
  const add = (r: Omit<Route, 'text' | 'own' | 'asks' | 'blind' | 'scoped'>) => {
    const { text, own, blind } = reach(r.handler);
    const src = r.handler.mod.file.content;
    // NestJS hands the caller over as a decorated parameter: `@CurrentUser() user`.
    const injected = !!r.nest && /@(?!(?:Param|Query|Body|Args?|Parent|Root|Info|Headers?|HostParam|Re[qs]|Request|Response|Next|Ip|UploadedFiles?)\b)\w+\(/.test(src.slice((r.handler.node.key as AstNode).end ?? 0, (r.handler.node.body as AstNode).start ?? 0));
    // A token of the record itself, compared in the handler, opens the door as well.
    const byToken = !!r.kind && /(?:[!=]==?\s*\w*[tT]oken|\b\w*[tT]oken\s*[!=]==?)\b/.test(own) && REFUSES.test(own);
    routes.push({ ...r, text, own, blind, asks: byToken || blind || injected || ASKS.test(text.replace(/\[\s*['"](\w+)['"]\s*\]/g, '.$1').replace(/\bsession\??\.(?:cart|basket|message\w*|flash|captcha|locale|lang\w*)\b/gi, '')), scoped: injected && /\.(?:find\w*|delete\w*|remove\w*|update\w*)\(\s*\{[^}]*\b(?:owner|user|author|creator|account|tenant|org)\w*/i.test(text) });
  };
  const routeFiles = new Set(mods.filter((m) => /\.(?:get|post|put|patch|delete|all|use|register|route|addHook)\s*\(/.test(m.file.content)).map((m) => m.file.path));

  /** Where `expr` leads when it names a router: `file#name`, `file#*` for whatever the file exports. */
  const routerOf = (mod: ParsedModule, expr: AstNode): string | null => {
    if (isFunction(expr)) return null;
    const text = textOf(mod, expr);
    const required = /\brequire\(\s*['"]([^'"]+)['"]\s*\)/.exec(text);
    if (required) {
      const base = required[1].replace(/^\.\//, '').replace(/^(?:\.\.\/)+/, '').replace(/\.[cm]?[jt]s$/, '');
      const target = mods.find((m) => routeFiles.has(m.file.path) && m !== mod && (m.file.path.replace(/\.[cm]?[jt]sx?$/, '').endsWith(base) || m.file.path.replace(/\/index\.[cm]?[jt]sx?$/, '').endsWith(base)));
      return target ? `${target.file.path}#*` : null;
    }
    const root = /^(?:new\s+)?(\w+)/.exec(text)?.[1];
    if (!root) return null;
    const imp = mod.imports.get(root);
    if (imp) {
      if (!routeFiles.has(imp.targetFilePath)) return null;
      return `${imp.targetFilePath}#${/^(?:default|\*)$/.test(imp.importedName) || /^new\b/.test(text) ? '*' : imp.importedName}`;
    }
    return new RegExp(`\\b${root}\\s*(?::[^=\\n]+)?=\\s*(?:new\\s+)?[\\w.]*(?:Router|express|Hono|Koa|fastify)\\b`, 'i').test(mod.file.content) ? `${mod.file.path}#${root}` : null;
  };

  /** `const orders = require('./orders')(db)`, `const orders = orderRoutes(db)`: the call behind the name, if that file sets up routes. */
  const calledFor = new Map<string, AstNode>();
  for (const mod of mods) {
    if (!routeFiles.has(mod.file.path)) continue;
    walkAst(mod.ast, (n) => {
      if (n.type === 'VariableDeclarator' && (n.id as AstNode).type === 'Identifier' && (n.init as AstNode | undefined)?.type === 'CallExpression') calledFor.set(`${mod.file.path}#${String((n.id as AstNode).name)}`, n.init as AstNode);
    });
  }
  const SETS_ROUTES = /\.(?:get|post|put|patch|delete|all|route)\(\s*['"`]\//;
  const behind = (mod: ParsedModule, expr: AstNode): AstNode => {
    const call = expr.type === 'Identifier' ? calledFor.get(`${mod.file.path}#${String(expr.name)}`) : undefined;
    if (!call || (call.callee as AstNode).type === 'MemberExpression' || (call.callee as AstNode).name === 'require') return expr;
    const key = builtRouter(mod, call) ?? routerOf(mod, call);
    const file = key && mods.find((m) => m.file.path === key.split('#')[0]);
    return file && file !== mod && SETS_ROUTES.test(file.file.content) ? call : expr;
  };

  /** `signIn(db)`: a function of the project that returns a middleware, not one that sets up routes. */
  const makesMiddleware = (mod: ParsedModule, expr: AstNode) => {
    const fn = expr.type === 'CallExpression' ? resolve(mod, expr.callee as AstNode, undefined, true) : null;
    const body = fn ? textOf(fn.mod, fn.node) : '';
    return /\bnext\b/.test(body) && !/\.(?:get|post|put|patch|delete|route)\(\s*['"`]\//.test(body);
  };
  /** `app.route('/', bookRoutes(db))`: the router that function sets up and returns. */
  const builtRouter = (mod: ParsedModule, expr: AstNode): string | null => {
    const fn = expr.type === 'CallExpression' ? resolve(mod, expr.callee as AstNode, undefined, true) : null;
    if (!fn) return null;
    const body = textOf(fn.mod, fn.node);
    const name = /\breturn\s+(\w+)\s*;?\s*\}\s*$/.exec(body)?.[1];
    return name && new RegExp(`\\b${name}\\s*(?::[^=\\n]+)?=\\s*(?:new\\s+)?[\\w.]*(?:Router|Hono)\\b`).test(body) ? `${fn.mod.file.path}#${name}@${fn.node.start}-${fn.node.end}` : null;
  };

  for (const mod of mods) {
    if (!routeFiles.has(mod.file.path)) continue;
    walkAst(mod.ast, (n) => {
      if (n.type !== 'CallExpression') return;
      const callee = n.callee as AstNode;
      const method = getMemberName(callee);
      const list = args(n);
      if (!method || !list.length) {
        // `require('./routes')(app)`, `setupRoutes(app)`: the routes are registered on the application handed over.
        const passed = list.findIndex((a) => a.type === 'Identifier' && /^(?:app|server|router|fastify|api)$/i.test(String(a.name)));
        // An imported setup function names its application itself: `function registerUsers(app)`.
        const fn = passed >= 0 ? resolve(mod, callee) : null;
        const key = passed >= 0 && !fn ? routerOf(mod, callee) : null;
        const param = fn ? textOf(fn.mod, ((fn.node.params as AstNode[]) ?? [])[passed]).split(':')[0] : '';
        if (key || param) uses.push({ mod, receiver: String(list[passed].name), pos: n.start ?? 0, prefix: '', guards: [], targets: [key ?? `${fn!.mod.file.path}#${param}`] });
        return;
      }
      const object = callee.object as AstNode;
      // A chain (`app.use(a).use(b)`) belongs to the receiver it starts from.
      let base = object;
      while (base.type === 'CallExpression' && /^(?:use|get|post|put|patch|delete|all)$/.test(getMemberName(base.callee as AstNode) ?? '')) base = (base.callee as AstNode).object as AstNode;
      const receiver = textOf(mod, base);
      if ((/^(?:use|register|addHook)$/.test(method) || (method === 'route' && list.length === 2)) && /^[\w$.]+$/.test(receiver)) {
        const path = getStringValue(list[0]);
        const options = list[1]?.type === 'ObjectExpression' ? /prefix\s*:\s*['"`]([^'"`]+)/.exec(textOf(mod, list[1]))?.[1] : undefined;
        const use: Use = { mod, receiver, pos: n.end ?? 0, prefix: method === 'addHook' ? '' : path ?? options ?? '', guards: [], targets: [] };
        if (/\b(?:express\.static|serveStatic|koaStatic|fastifyStatic|serve)\b/.test(textOf(mod, n))) {
          const folders = [path ?? options ?? '', ...flat(list).map((a) => (a.type === 'CallExpression' ? textOf(mod, args(a)[0]).replace(/\)$/, '') : ''))];
          if (folders.some((f) => PRIVATE_FOLDER.test(f))) privateFolders.push({ mod, node: n, receiver, prefix: use.prefix, own: flat(list) });
        }
        for (const given of flat(list)) {
          const a = behind(mod, given);
          if (a.type === 'StringLiteral' || a.type === 'ObjectExpression') continue;
          const plugin = method === 'register' ? resolve(mod, a) : null;
          const param = plugin ? textOf(plugin.mod, ((plugin.node.params as AstNode[]) ?? [])[0]).split(':')[0] : '';
          const built = param ? null : builtRouter(mod, a);
          const target = param ? `${plugin!.mod.file.path}#${param}` : built ?? routerOf(mod, a);
          const guard = built || (target && !resolve(mod, a, undefined, a.type === 'MemberExpression') && !madeBy(mod, a) && !makesMiddleware(mod, a)) ? null : target && param ? null : guardOf(mod, a);
          if (guard) use.guards.push(guard);
          else if (target) use.targets.push(target);
        }
        if (use.guards.length || use.targets.length) uses.push(use);
        return;
      }
      if (!VERBS.test(method)) return;
      let path = getStringValue(list[0]);
      let rest = list.slice(1);
      if (base.type === 'CallExpression' && getMemberName(base.callee as AstNode) === 'route') {
        path = getStringValue(args(base)[0]);
        rest = list;
      }
      if (path === null || !/^(?:\/|\*|$)/.test(path) || !rest.length) return;
      const owner = base.type === 'CallExpression' ? textOf(mod, (base.callee as AstNode).object as AstNode) : receiver;
      if (/\b(?:axios|http|request|fetch|client|supertest|agent|cache|redis|nock|\$)\b/i.test(owner)) return;
      const expanded = flat(rest);
      let last = expanded[expanded.length - 1];
      const guards: Guard[] = [];
      for (const o of expanded.filter((a) => a.type === 'ObjectExpression')) {
        for (const prop of (o.properties as AstNode[]) ?? []) {
          const key = String((prop.key as AstNode | undefined)?.name ?? '');
          const value = (prop.type === 'ObjectMethod' ? prop : prop.value) as AstNode | undefined;
          if (/^(?:preHandler|onRequest|preValidation|beforeHandler|middleware)$/.test(key) && value) {
            for (const g of flat([value])) guards.push(guardOf(mod, g) ?? { text: textOf(mod, g), login: true, role: /admin|role|moderator|owner|can[A-Z]/i.test(textOf(mod, g)), owner: false });
          }
          if (key === 'handler' && value && last === o) last = value;
        }
      }
      // `asyncHandler(controller.remove)`, `handler.bind(this)`
      let wrapped = '';
      while (last?.type === 'CallExpression') {
        const inner = getMemberName(last.callee as AstNode) === 'bind' ? ((last.callee as AstNode).object as AstNode) : args(last).find((a) => isFunction(a) || /^(?:Identifier|MemberExpression|CallExpression)$/.test(a.type));
        if (!inner) break;
        wrapped += textOf(mod, last.callee as AstNode);
        last = inner;
      }
      if (!last) return;
      const classOf = [...mod.methodsByOwner.keys()].find((o) => receiver.startsWith('this.') && [...mod.methodsByOwner.get(o)!.values()].length > 0);
      const passedOn = forwards(last);
      const handler: Fn | null = (passedOn && resolve(mod, passedOn, classOf, true)) ?? (isFunction(last) ? { mod, node: last, owner: classOf } : resolve(mod, last, classOf, true));
      if (!handler) return;
      if (wrapped && AUTH_NAME.test(wrapped)) guards.push({ text: wrapped, login: true, role: ROLE_TEST.test(wrapped), owner: false });
      const between = expanded.slice(0, -1).filter((a) => a.type !== 'ObjectExpression');
      for (const g of between) {
        const guard = guardOf(mod, g);
        if (guard) guards.push(guard);
      }
      add({ mod, node: n, receiver: owner, method, path, guards, handler, name: isFunction(last) ? '' : textOf(mod, last).slice(0, 80), middleware: between.map((g) => textOf(mod, g)).join(' '), mounted: false });
    });
  }

  // --- Guards from where the router is mounted ---
  const exported = (mod: ParsedModule, receiver: string) => [`${mod.file.path}#${receiver}`, `${mod.file.path}#*`];
  /** Two functions of one file may each build a router called `app`. */
  const within = (target: string, pos: number) => {
    const span = /@(\d+)-(\d+)$/.exec(target);
    return !span || (pos >= Number(span[1]) && pos <= Number(span[2]));
  };
  const plain = (target: string) => target.replace(/@\d+-\d+$/, '');
  const inherited = (mod: ParsedModule, receiver: string, pos: number, seen = new Set<string>()): { guards: Guard[]; prefix: string; mounted: boolean } => {
    const id = `${mod.file.path}#${receiver}`;
    if (seen.has(id) || seen.size > 12) return { guards: [], prefix: '', mounted: false };
    const next = new Set(seen).add(id);
    const all = uses.filter((u) => u.targets.some((t) => exported(mod, receiver).includes(plain(t)) && within(t, pos)) && !(u.mod === mod && u.receiver === receiver));
    // A file may export several routers: the mount of the default one says nothing about one that is mounted by name.
    const byItsName = all.filter((u) => u.targets.some((t) => plain(t) === id));
    const mounts = byItsName.length ? byItsName : all;
    const found = mounts.map((u) => {
      const outer = inherited(u.mod, u.receiver, u.pos, next);
      return { guards: [...outer.guards, ...before(u.mod, u.receiver, u.pos, u.prefix), ...u.guards], prefix: join(outer.prefix, u.prefix), mounted: true };
    });
    // A router mounted twice is as open as its most open mount.
    return found.sort((a, b) => a.guards.length - b.guards.length)[0] ?? { guards: [], prefix: '', mounted: /\blisten\s*\(/.test(mod.file.content) };
  };
  const before = (mod: ParsedModule, receiver: string, pos: number, path: string) =>
    uses.filter((u) => u.mod === mod && u.receiver === receiver && u.pos < pos && !u.targets.length && (!u.prefix || u.prefix === '*' || join(path, '').startsWith(join(u.prefix.replace(/\*$/, ''), ''))))
      .flatMap((u) => u.guards);
  // Fastify autoload: hooks in `autohooks` cover the folder below them.
  const autohooks = uses.filter((u) => /(?:^|\/)\.?autohooks\.[cm]?[jt]s$/.test(u.mod.file.path));
  for (const r of routes) {
    const outer = inherited(r.mod, r.receiver, r.node.start ?? 0);
    const folder = autohooks.filter((u) => r.mod.file.path.startsWith(u.mod.file.path.replace(/[^/]+$/, ''))).flatMap((u) => u.guards);
    r.guards = [...outer.guards, ...folder, ...before(r.mod, r.receiver, r.node.start ?? 0, r.path), ...r.guards];
    r.mounted = outer.mounted;
    r.path = join(outer.prefix, r.path);
  }

  collectNest(mods, code, add);

  // Server actions run through a wrapper that signs the caller in: `export const x = withUser(schema, async (data, user) => ...)`.
  for (const mod of mods) {
    if (!/^\s*(?:\/\/[^\n]*\n|\s)*['"]use server['"]/.test(mod.file.content)) continue;
    walkAst(mod.ast, (n) => {
      if (n.type !== 'VariableDeclarator' || (n.init as AstNode | undefined)?.type !== 'CallExpression') return;
      const call = n.init as AstNode;
      const body = args(call).find((a) => isFunction(a));
      const wrapper = textOf(mod, call.callee as AstNode);
      if (!body || !/user|auth|session|protected|team|member|secure/i.test(wrapper)) return;
      add({ mod, node: n, receiver: 'action', method: 'post', path: '', guards: [{ text: wrapper, login: true, role: /admin|role|owner/i.test(wrapper), owner: false }], handler: { mod, node: body }, name: textOf(mod, n.id as AstNode), middleware: '', mounted: true });
    });
  }

  for (const e of collectEntryPoints(mods, code)) {
    const guards = [...e.guards.map((g) => ({ text: g.text, login: true, role: g.role, owner: false })), ...(e.guard ? [{ text: e.guard, login: true, role: e.guard === 'middleware role', owner: false }] : [])];
    add({ mod: e.mod, node: e.fn, nest: e.decorated, receiver: e.owner ?? e.kind, kind: e.kind, method: e.method, path: e.path, guards, handler: { mod: e.mod, node: e.fn, owner: e.owner }, name: e.name, middleware: '', mounted: true });
  }

  // `if (!requireAdmin(request, reply)) return;` as the handler's first step does what a guard on the route does.
  for (const r of routes) {
    const m = /(?:=>|\))\s*\{\s*(?:try\s*\{\s*)?(?:if\s*\(\s*!\s*\(?\s*(?:await\s+)?([\w.]+)\(\s*(?:req|request|c|ctx)\b[^\n]*\)\s*\{?\s*return\b|(?:await\s+)?((?:\w+\.)*(?:require|ensure|assert)\w+)\(\s*(?:req|request|c|ctx)\b[^\n]*\);)/.exec(textOf(r.handler.mod, r.handler.node));
    const name = (m?.[1] ?? m?.[2] ?? '').split('.').pop()!;
    if (/^(?:require|ensure|assert|authori[sz]e|check|verify|is|has|can)\w*(?:admin|auth|user|session|login|access|permission|role|owner|member|staff)/i.test(name)) {
      r.guards.push({ text: name, login: true, role: /admin|role|permission|staff/i.test(name), owner: /^canAccess|owner/i.test(name) });
    }
  }

  // --- What stands out ---
  const open = findOpenAppFiles(mods.map((m) => m.file));
  const onePassword = ONE_PASSWORD.test(code) && !PERSON.test(code) && !/@UseGuards|\b(?:User|users)\b/.test(mods.map((m) => uncommented(m.file.content)).join('\n'));
  const knowsRoles = routes.some((r) => r.guards.some((g) => g.role)) || /\bis_?admin\b|\brole['"]?\s*[:=!]|\.role\b/i.test(code);
  // A guard that is used on the admin pages only is the staff sign-in: passing it already means being staff.
  const usage = new Map<string, { admin: number; all: number }>();
  for (const r of routes) {
    for (const text of new Set(r.guards.map((g) => g.text))) {
      const u = usage.get(text) ?? { admin: 0, all: 0 };
      u.all++;
      if (ADMIN_PATH.test(r.path)) u.admin++;
      usage.set(text, u);
    }
  }
  const staff = (g: Guard) => (usage.get(g.text)?.admin ?? 0) >= 4 && usage.get(g.text)!.admin >= 0.8 * usage.get(g.text)!.all;

  const strangers = openRecords(owners, code);
  /** `validateSession(req)`, `req.headers['x-app-token']`: a way of its own to know the caller. */
  const recognises = /\b(?:(?:validate|verify|require|check|authenticate)_?(?:Session|Auth|Token|User|Login)|get_?(?:Session|Auth))\w*\(\s*(?:req|request|ctx|c)\b|\bheaders?\??\.?(?:\[|get\(|\()\s*['"][\w-]*(?:token|session|api-?key|auth)/i.test(code);
  // Somewhere else the same project shows people only what is theirs.
  const keepsApart = /\b(?:user_?id|owner\w*|customer_?id|account_?id|user|author\w*)\b['"`]?\s*(?:===?|=|:)\s*(?:\$\{)?(?:req|request|ctx)\)?\??\.(?:user|session)\b|(?:user_?id|owner_?id|customer_?id)\s*=\s*\?[\s\S]{0,120}?(?:req|request)\??\.(?:user|session)\b/i.test(code);
  const sectionRoles = new Set(routes.flatMap((r) => r.guards.flatMap((g) => (/^\w[\w.]*\(/.test(g.text) ? [...g.text.matchAll(/['"](\w+)['"]/g)].map((m) => m[1].toLowerCase()) : []))).filter((name) => !ORDINARY_ROLE.test(name)));
  const toolServer = /@modelcontextprotocol\/sdk/.test(code) && /\bexec(?:Sync|File)?\(|\bspawn(?:Sync)?\(|\b(?:write|read)File(?:Sync)?\(|\bunlink\(|\.query\(/.test(code);
  const seen = new Set<string>();
  const report = (rule: 'BE-MISSING-AUTHZ' | 'BE-BOLA-IDOR', r: Route, title: string) => {
    // `router.get('/x', (req, res) => { find(req, res); })`: the guard is missing on the route, not in the function.
    const handed = r.handler.mod !== r.mod && isFunction(args(r.node).at(-1));
    const line = nodeLine(handed ? r.node : r.handler.node.type === 'ClassMethod' ? (r.handler.node.key as AstNode) : (r.handler.mod === r.mod && isFunction(args(r.node).at(-1)) ? r.node : r.handler.node));
    const file = handed ? r.mod.file : r.handler.mod.file;
    if (seen.has(`${file.path}:${line}`)) return;
    seen.add(`${file.path}:${line}`);
    const base = extendedFinding('BE-MISSING-AUTHZ', line);
    const span = handed ? r.node : r.handler.node;
    const covers = (at: string, l: number) => (at === file.path && l >= nodeLine(span) && l <= (span.loc?.end.line ?? line)) || (at === r.mod.file.path && l === nodeLine(r.node));
    // The handler may start well above the statement that reads or changes the record.
    const touched = file.content.slice(startOf(span), span.end ?? 0).search(/\.(?:query|execute|prepare|find\w*|update\w*|delete\w*|insert\w*|from|select)\s*(?:<[^>\n]*>)?\(/);
    const recordLine = touched < 0 ? line : file.content.slice(0, startOf(span) + touched).split('\n').length;
    result.detections.push({ covers, finding: {
      ...base,
      ...(rule === 'BE-BOLA-IDOR' ? { ruleId: rule, reaches: r.text, cweId: 'CWE-639', sinkKey: `bola:access:line:${line}`, vulnFamily: 'bola-idor' } : {}),
      title,
      engine: ENGINE,
      file: file.path,
      line,
      evidence: buildCodeEvidence(file, line, ENGINE, { note: `${r.method.toUpperCase()} ${r.path || r.name}` }),
      ...(recordLine === line ? {} : { additionalEvidence: [buildCodeEvidence(file, recordLine, ENGINE, { note: 'The record is read or changed here' })] }),
    } });
  };

  for (const r of routes) {
    if (!r.guards.some((g) => g.role || staff(g))) clientDecides(r, result.detections);
    const login = r.guards.some((g) => g.login);
    // One password for the whole tool: whoever is in may do everything, there is nobody else.
    const settles = (login && onePassword) || r.guards.some((g) => g.role || g.owner || staff(g));
    const facts = { ...r, kind: r.kind ?? 'http', params: ((r.handler.node.params as AstNode[]) ?? []).map((p) => textOf(r.handler.mod, p)).join(' '), signedIn: login && !r.asks && keepsApart && !ADMIN_PATH.test(r.path) };
    if (!r.guards.some((g) => g.role)) trustsTheClient(r, facts, result.detections);
    const places = [`${r.mod.file.path}:${nodeLine(r.node)}`, `${r.handler.mod.file.path}:${nodeLine(r.handler.node)}`,
      ...(r.nest ? [r.nest, r.node.key as AstNode].map((n) => `${r.mod.file.path}:${nodeLine(n)}`) : [])];
    // A comparison with the owner made in a helper; one in the handler itself is judged by the data-flow analysis.
    const helperChecks = OWNER_COMPARE.test(r.text) && !OWNER_COMPARE.test(r.own) && (REFUSES.test(r.text + r.own) || /\b404\b|not\s*found/i.test(r.text));
    if (settles || helperChecks || r.scoped) for (const p of places) result.settled.add(p);
    if (login) for (const p of places) result.guarded.add(p);
    // Tools an assistant can run (commands, files, queries) behind an address that asks nobody who is calling.
    if (toolServer && !login && !r.kind && !r.nest && r.method !== 'get' && MCP_REQUEST.test(r.own) && !/authorization|bearer|api_?key|\bauth\w*\(|(?:verify|require|check)\w*(?:Token|Auth)/i.test(r.own) && !onlyHere(r.mod.file.content)) {
      report('BE-MISSING-AUTHZ', r, 'Tool Server Answers Everyone Without a Sign-In');
      continue;
    }
    if (!login && !r.asks && !r.kind && !r.nest && r.mounted && SEEDS.test(r.path) && changesData(r.text) && SEEDED_ACCOUNT.test(r.text) && !/NODE_ENV/.test(r.text) && !FIRST_RUN.test(r.text)) {
      report('BE-MISSING-AUTHZ', r, 'Seeding Route Anyone Can Call Creates Known Accounts');
      continue;
    }
    if (settles || (open.has(r.mod.file.path) && !strangers.people)) continue;

    const about = `${r.path} ${r.name} `;
    const changes = changesData(r.text) || /upload|multer/i.test(r.middleware);
    // People sign in here, yet nothing ever recognises them again: only what is plainly theirs or the staff's is worth a word.
    if (open.has(r.mod.file.path)) {
      if (login || r.asks || !r.mounted || r.nest || r.kind || recognises) continue;
      const exposed = WIPES.test(r.path) && changes && DESTROYS.test(r.text) ? 'Reset Route Anyone Can Call' : strangers.exposed(facts);
      if (exposed) report('BE-MISSING-AUTHZ', r, exposed);
      continue;
    }
    // Next.js keeps every route in a file of its own; the files together are what a router is elsewhere.
    const siblings = routes.filter((s) => s !== r && s.receiver === r.receiver && (s.mod === r.mod || r.kind === 'next'));
    const guardedSibling = siblings.some((s) => s.guards.some((g) => g.login) || (s.asks && REFUSES.test(s.text)));
    // Whoever is called on to sign in and then forgotten was not asked for a role either; `role` is then only a column.
    // `if (!session?.user?.isAdmin) throw …` does look at who is calling.
    const asksRole = /\bif\s*\([^;{]*(?:\bis_?(?:super_?)?admin\b|\buser\??\.role|\bis_?staff\b)[^;{]*\)\s*\{?\s*(?:return|throw)\b/i.test(r.own);
    const forgotten = !asksRole && callerUnused(r.own);
    const roleAsked = !forgotten && ROLE_TEST.test(r.text);
    if (!ROLE_TEST.test(r.text.replace(/\brole\w*\s*[!=]==?\s*(?:undefined|null)\b/g, '')) && !r.nest && strangers.anyRecord(facts)) {
      report('BE-BOLA-IDOR', r, 'Caller Is Identified but May Name Anybody\'s Record');
      continue;
    }

    const anyRead = (forgotten || facts.signedIn) && !roleAsked && !(facts.signedIn && PUBLIC.test(about)) && !CATALOGUE.test(r.path) && !/\/(?:api-?)?(?:docs|openapi|swagger)(?:\.\w+)?$/i.test(r.path) && strangers.anyRead({ ...facts, text: withoutSignIn(r.handler, r.text) });
    if (anyRead && (login || r.asks)) {
      report('BE-BOLA-IDOR', r, anyRead);
      continue;
    }

    const adminForAll = ADMIN_PATH.test(r.path) && knowsRoles && !roleAsked && (changes || READ.test(r.text));
    if (!login && r.asks && !r.blind && forgotten && adminForAll) {
      report('BE-MISSING-AUTHZ', r, 'Administrative Route Requires Only a Signed-In User');
      continue;
    }

    if (!login) {
      const wipes = WIPES.test(r.path) && changes && DESTROYS.test(r.text) && !/NODE_ENV/.test(r.own);
      // An admin page that reads the visitor's cart from the session still lets everybody in.
      if ((r.asks && (r.blind || !ADMIN_PATH.test(r.path) || REFUSES.test(r.text) || /\b(?:require|ensure|assert)\w*(?:Admin|Role|Permission|Staff)\w*\s*\(/.test(r.own))) || (!wipes && FIRST_RUN.test(r.text))) continue;
      if (WIPES.test(r.path) && (wipes || !/passw|e-?mail/i.test(r.path + r.own)) && (changes || /\breset\w*\s*\(|\bdrop\w*\(|\btruncate|\bseed\w*\(/i.test(r.text))) {
        report('BE-MISSING-AUTHZ', r, 'Reset Route Anyone Can Call');
        continue;
      }
      const meta = args(r.node)[1];
      if (!ADMIN_PATH.test(r.path) && ((r.method === 'get' && !changes && picksShownColumns(r.text)) ||
        (/^(?:get|post)$/.test(r.method) && !/\/:/.test(r.path) && meta?.type === 'ObjectExpression' && LEFT_OPEN.test(textOf(r.mod, meta))))) continue;
      // A change under /admin has a clearer name further down.
      const exposed = r.mounted && !(ADMIN_PATH.test(r.path) && r.method !== 'get') && !(r.nest && !r.kind) ? strangers.exposed(facts) : null;
      if (exposed) {
        report('BE-MISSING-AUTHZ', r, exposed);
        continue;
      }
      // What visitors send in through a public form is for the staff to read.
      if (r.method === 'get' && INTAKE.test(r.path) && guardedSibling && READ.test(r.text) && !changes) {
        report('BE-MISSING-AUTHZ', r, 'Messages Sent Through a Public Form Readable by Everyone');
        continue;
      }
      // A new API token for the record named in the path is not a way to sign in.
      if (PUBLIC.test(/\/:/.test(r.path) ? about.replace(/(?:re)?(?:generate|create|rotate|new)-?token/i, '') : about) || (r.method === 'post' && SIGN_UP.test(r.path))) continue;
      // Controllers of a project that uses `@UseGuards` are judged by `unguardedControllers`.
      if (r.nest && !r.kind && /@UseGuards/.test(code)) continue;
      if (ADMIN_PATH.test(r.path) && (changes || READ.test(r.text) || (r.method === 'post' && !r.kind) || (r.method === 'get' && strangers.people && /\bres\.render\(/.test(r.own) && !/passw|log-?in|sign-?in/i.test(r.own))) && (r.mounted || guardedSibling)) report('BE-MISSING-AUTHZ', r, 'Administrative Route Without Any Guard');
      else if (changes && guardedSibling && !((r.kind || r.method === 'get') && COUNTS_UP.test(r.text)) && (r.method !== 'get' || CLIENT_KEY.test(r.own))) report('BE-MISSING-AUTHZ', r, 'Unguarded Change Next to Guarded Routes');
      else if (r.method === 'get' && !changes && READ.test(r.text) && !CATALOGUE.test(r.path) && (!r.kind || r.kind === 'next') && siblings.some((s) => s.method === 'get' && s.guards.some((g) => g.login) && collection(s.path) === collection(r.path))) report('BE-MISSING-AUTHZ', r, 'Unguarded Read of Records Another Route Guards');
      else if (r.method === 'get' && guardedSibling && PERSONAL.test(r.path) && !CATALOGUE.test(r.path) && READ.test(r.text) && !changes) report('BE-MISSING-AUTHZ', r, 'Unguarded Read of Personal Records Next to Guarded Routes');
      continue;
    }

    if (adminForAll && !r.guards.some((g) => ROLE_TEST.test(g.text))) {
      report('BE-MISSING-AUTHZ', r, 'Administrative Route Requires Only a Signed-In User');
      continue;
    }
    if (roleAsked) continue;
    const section = /^\/(?:api\/)?(?:v\d+\/)?([\w-]+)\/[\w-]/.exec(r.path)?.[1].toLowerCase();
    if (section && changes && !r.asks && sectionRoles.has(section)) {
      report('BE-MISSING-AUTHZ', r, 'Section of One Role Open to Every Signed-In User');
      continue;
    }
    // Membership and roles decide what others may do; the project knows roles and this change asks for none.
    if (knowsRoles && changes && /^(?:invite|remove|delete|add|update|change|set)\w*(?:Member|Role|Invitation)/i.test(r.name.split('.').pop() ?? '')) {
      report('BE-MISSING-AUTHZ', r, 'Membership or Role Change Without a Role Check');
      continue;
    }
    if (r.method === 'get' && !r.asks && SIGN_UP.test(r.path) && knowsRoles && READ.test(r.text) && !changes) {
      report('BE-MISSING-AUTHZ', r, 'Any Signed-In User Can List All Accounts');
      continue;
    }
    // One guard before the whole GraphQL address: the resolver is the only place that can keep people apart.
    if (!r.asks && r.guards.some((g) => g.text === MOUNT_GUARD) && strangers.exposed(facts)) {
      report('BE-BOLA-IDOR', r, 'Records of Anybody Open to Every Signed-In User');
      continue;
    }
    // Whoever is signed in names the account and gives it a new password.
    if (!r.asks && changes && /passw/i.test(r.path) && r.method !== 'get' && /\b(?:email|user_?name|\w*[iI]d)\b/.test(r.own) && !/token|\bcode\b|\botp\b|(?:old|current)_?passw/i.test(r.own)) {
      report('BE-BOLA-IDOR', r, 'Any Signed-In User Can Set the Password of Any Account');
      continue;
    }
    if (r.asks || PUBLIC.test(about) || (r.method === 'post' && CONTRIBUTION.test(r.path))) continue;
    const byClientKey = r.nest ? /@(?:Param|Query|Body|Args?)\(/.test(r.own) : CLIENT_KEY.test(r.own);
    if (changes && byClientKey) {
      if (result.detections.some((d) => d.finding.title.startsWith('Owner of the New') && d.finding.file === r.handler.mod.file.path && d.finding.line >= nodeLine(r.handler.node) && d.finding.line <= (r.handler.node.loc?.end.line ?? 0))) continue;
      if (r.method !== 'post' || /\/[:{]/.test(r.path) || /\bid\b|_id\b|\w+Id\b/.test(r.own)) report('BE-BOLA-IDOR', r, 'Record Changed by a Client-Supplied Key Without Looking at the Caller');
      // Creating shared records (products, coupons) is staff work where the project has staff.
      else if (SHARED_GOODS.test(about) && routes.some((s) => s.guards.some((g) => g.role))) report('BE-MISSING-AUTHZ', r, 'Any Signed-In User Can Create Shared Records');
    } else if (!changes && byClientKey && READ.test(r.text) && /\/:/.test(r.path) && !SECRET_IN_PATH.test(r.path) && !CONTRIBUTION.test(r.path) && !CATALOGUE.test(r.path) && siblings.some((s) => s.method === 'get' && s.asks && CLIENT_KEY.test(`${s.own}${s.nest ? 'req.params' : ''}`))) {
      report('BE-BOLA-IDOR', r, 'Record Read by a Client-Supplied Key Without Looking at the Caller');
    }
  }
  for (const f of privateFolders) {
    const outer = inherited(f.mod, f.receiver, f.node.start ?? 0);
    if (open.has(f.mod.file.path) || [...outer.guards, ...before(f.mod, f.receiver, f.node.start ?? 0, f.prefix)].length || f.own.some((a) => a.type !== 'StringLiteral' && !/static|\bserve\b/i.test(textOf(f.mod, a)) && guardOf(f.mod, a))) continue;
    const line = nodeLine(f.node);
    result.detections.push({ covers: () => false, finding: { ...extendedFinding('BE-MISSING-AUTHZ', line), title: 'Private Folder Served to Everyone', engine: ENGINE, file: f.mod.file.path, line, evidence: buildCodeEvidence(f.mod.file, line, ENGINE, { note: 'No guard stands before the files' }) } });
  }
  const byRole = new Map<AstNode, boolean>();
  for (const r of routes) byRole.set(r.handler.node, (byRole.get(r.handler.node) ?? true) && r.guards.some((g) => g.role || staff(g)));
  for (const r of routes) if (byRole.get(r.handler.node)) result.privileged.push({ file: r.handler.mod.file.path, from: nodeLine(r.handler.node), to: r.handler.node.loc?.end.line ?? nodeLine(r.handler.node) });
  tenantFromClient(mods, result.detections);
  ownerless(mods, result.detections);
  result.detections.push(...forgottenCaller(mods, owners, result.detections.map((d) => d.finding)).map((finding) => ({ covers: () => false, finding })));
  if (!/\bwhitelist\s*:\s*true/.test(code)) mergedIntoRecord(mods, result.detections);
  return result;
}

const ROLE_FIELD = 'role|roles|is_?[aA]dmin|admin|is_?[sS]taff|is_?[sS]uper_?[uU]ser|permissions';
const MONEY_FIELD = '\\w*(?:[tT]otal|[aA]mount|[pP]rice)\\w*';
const STORES = '(?:\\bcreate\\w*|\\binsert\\w*|\\bsave|\\bupdate\\w*|\\bnew\\s+[A-Z]\\w*|INSERT\\s+INTO|UPDATE\\s)[^;]{0,900}?';

/** Values only the server may decide, a role at sign-up or what an order costs, stored as the request states them. */
function clientDecides(r: Route, out: AccessModelResult['detections']) {
  if (!changesData(r.text)) return;
  const body = '(?:await\\s+)?(?:req|request|ctx\\.request)\\.(?:body\\b|json\\(\\))';
  const aliases = [...r.own.matchAll(new RegExp(`\\b(\\w+)\\s*(?::[^=\\n]+)?=\\s*${body}\\s*(?:;|\\n|\\|\\||\\?\\?)`, 'g'))].map((m) => m[1]);
  const source = `(?:${['(?:req|request|ctx\\.request)\\.body', ...aliases].join('|')})`;
  /** Expressions that hold the named field as the client sent it. */
  const taken = (field: string) => {
    const names = [`${source}\\.(?:${field})`];
    for (const m of r.own.matchAll(new RegExp(`\\b(\\w+)\\s*(?::[^=\\n]+)?=\\s*(?:parseInt|parseFloat|Number|String|Boolean)?\\(?${source}\\.(?:${field})\\b(?!\\s*[=!]=)`, 'g'))) names.push(m[1]);
    for (const m of r.own.matchAll(new RegExp(`\\{([^{}]*)\\}\\s*(?::[^=\\n]+)?=\\s*(?:${body}|${source})`, 'g'))) {
      for (const part of m[1].split(',')) {
        const [key, local] = part.split('=')[0].split(':').map((x) => x.trim());
        if (new RegExp(`^(?:${field})$`).test(key)) names.push(local || key);
      }
    }
    return names;
  };
  const emit = (value: string, finding: Partial<RawDetection>) => {
    const from = r.handler.node.loc?.start.line ?? 1;
    const lines = r.handler.mod.file.content.split('\n').slice(from - 1, r.handler.node.loc?.end.line);
    const line = from + Math.max(lines.findIndex((l) => new RegExp(value).test(uncommented(l))), 0);
    out.push({ covers: () => false, finding: {
      ...extendedFinding('BE-MASS-ASSIGNMENT', line), ...finding, engine: ENGINE, file: r.handler.mod.file.path, line,
      evidence: buildCodeEvidence(r.handler.mod.file, line, ENGINE, { note: `${r.method.toUpperCase()} ${r.path || r.name}` }),
    } });
  };
  for (const value of taken(ROLE_FIELD)) {
    // `if (['user', 'admin'].includes(role))` at the public sign-up: the list itself lets administrators in.
    const list = new RegExp(`(\\b\\w+|\\[[^\\]]*\\])\\.(?:includes|indexOf)\\(\\s*(?:${value})\\b`).exec(r.own)?.[1];
    const offered = list && (list[0] === '[' ? list : new RegExp(`\\b${list}\\s*(?::[^=\\n]+)?=\\s*(?:new Set\\()?(\\[[^\\]]*\\])`).exec(r.handler.mod.file.content)?.[1]);
    if (offered && /['"`](?:super_?-?)?admin(?:istrator)?['"`]/i.test(offered) && r.method === 'post' && !r.asks && !r.guards.some((g) => g.login) && /regist|sign-?_?up|\/users?$|\/accounts?$/i.test(`${r.path} ${r.name}`)) {
      emit(value, { title: 'Sign-Up Lets the Visitor Choose the Administrator Role' });
      break;
    }
    // Compared with a list or a constant: the choice is limited by the server.
    if (new RegExp(`(?:${value})\\b\\s*[=!]={1,2}(?![=\\s]*(?:['"]?undefined\\b|null\\b))|(?:includes|has|indexOf|test)\\(\\s*(?:${value})\\b|\\[\\s*(?:${value})\\s*\\]`).test(r.own)) continue;
    const flag = new RegExp(`if\\s*\\(\\s*(?:${value})\\s*\\)[^;]{0,40}?=\\s*true\\b`);
    const stored = new RegExp(`${STORES}[{,\\[:(]\\s*(?:!!)?(?:${value})\\s*(?:\\|\\||\\?\\?|[,}\\])])`);
    // `role: req.body.role` is reported where it stands by the single-file rule.
    if (new RegExp(`(?:${ROLE_FIELD})\\s*[:=]\\s*(?:req|request|ctx\\.request)\\.body\\.`).test(r.own) && value === taken(ROLE_FIELD)[0] && !flag.test(r.own)) continue;
    // `if (body.role !== undefined) user.role = body.role; await user.save()`
    const assigned = new RegExp(`\\b\\w+\\.(?:${ROLE_FIELD})\\s*=(?!=)\\s*(?:${value})\\s*[;\\n]`).test(r.own) && !/\b(?:req|request|ctx)\.(?:user|session\S*)\??\.\w*(?:role|admin)/i.test(r.own);
    if (!flag.test(r.own) && !stored.test(r.own) && !assigned) continue;
    emit(value, { title: 'Role or Admin Flag Taken From the Request' });
    break;
  }
  if (r.guards.some((g) => g.login) && !r.asks) {
    const value = taken('(?:user|owner|author|creator|customer|account|sender)(?:_?[iI]d|Name)').find((v) => new RegExp(`${STORES}[{,\\[:(]\\s*(?:${v})\\s*[,}\\])]`).test(r.own));
    if (value && /^post$/.test(r.method)) emit(value, { ruleId: 'BE-BOLA-IDOR', cweId: 'CWE-639', vulnFamily: 'bola-idor', title: 'Owner of the New Record Taken From the Request' });
  }
  if (!/order|checkout|purchase|\bbuy/i.test(`${r.path} ${r.name}`) || /\bSELECT\b[^;]{0,80}price|\.(?:price|unit_?amount)\b[^;\n]{0,60}[=!]==?/i.test(r.text)) return;
  const items = taken('items|products|cart|lines');
  const sum = new RegExp(`\\b(?:${items.join('|')})\\b[^;]{0,30}\\.reduce\\([^;]{0,120}\\.(?:price|amount|cost)\\b`);
  const amount = sum.test(r.own) ? sum.source : taken(MONEY_FIELD).find((v) => new RegExp(`(?:${STORES}|${MONEY_FIELD}\\s*:\\s*[^,;\\n]{0,40}?)(?:${v})\\b`).test(r.own));
  if (amount) emit(amount, { ruleId: 'BE-CLIENT-PRICE', cweId: 'CWE-602', vulnFamily: 'client-price', sinkKey: `price:${r.handler.mod.file.path}:${nodeLine(r.handler.node)}`, title: 'Order Amount Taken From the Request', vulnerabilityCategory: 'Business Logic', recommendedRemediation: 'Look the price up on the server and compute the total from it.' });
}

/** NestJS controllers: guards on class and method, a global guard, and `consumer.apply(X).forRoutes(...)`. */
function collectNest(mods: ParsedModule[], code: string, add: (r: Omit<Route, 'text' | 'own' | 'asks' | 'blind' | 'scoped'>) => void) {
  const global = /\bAPP_GUARD\b|\.useGlobalGuards\(/.test(code);
  const usesRoles = /@Roles\(/.test(code);
  const ofRecords = guardsOfRecords(mods.map((m) => m.file.content));
  const covered: { path: string; method: string }[] = [];
  for (const m of code.matchAll(/\.apply\(([^)]*)\)([\s\S]{0,400}?)\.forRoutes\(([\s\S]*?)\)\s*[;}]/g)) {
    if (!AUTH_NAME.test(m[1])) continue;
    for (const e of m[3].matchAll(/path\s*:\s*['"`]([^'"`]+)['"`](?:\s*,\s*method\s*:\s*RequestMethod\.(\w+))?|['"`]([^'"`]+)['"`]|\b([A-Z]\w*Controller)\b/g)) {
      covered.push({ path: e[4] ?? join(e[1] ?? e[3], ''), method: (e[2] ?? 'ALL').toUpperCase() });
    }
  }
  const matches = (path: string, method: string, controller: string) => covered.some((c) =>
    (c.method === 'ALL' || c.method === method.toUpperCase()) &&
    (c.path === controller || c.path === path || c.path === '/*' || (/\*/.test(c.path) && path.startsWith(c.path.replace(/\/?[({*].*$/, '')))));
  for (const mod of mods) {
    if (!/@Controller\b/.test(mod.file.content)) continue;
    walkAst(mod.ast, (cls) => {
      if (cls.type !== 'ClassDeclaration') return;
      const own = decorators(mod, cls);
      const controller = own.find((d) => d.name === 'Controller');
      if (!controller) return;
      const className = String((cls.id as AstNode | undefined)?.name ?? '');
      for (const m of ((cls.body as AstNode).body as AstNode[]) ?? []) {
        if (m.type !== 'ClassMethod') continue;
        const found = decorators(mod, m);
        const verb = found.find((d) => /^(?:Get|Post|Put|Patch|Delete|All)$/.test(d.name));
        if (!verb) continue;
        const path = join(join(controller.arg, verb.arg), '');
        const guards: Guard[] = [...own, ...found].filter((d) => /^(?:UseGuards|Roles|Auth\w*|\w*Permissions?|Acl)$/.test(d.name))
          .map((d) => ({ text: d.text, login: true, role: /role|admin|permission|owner|polic|acl|abilit/i.test(d.text), owner: (d.text.match(/\w+/g) ?? []).some((g) => ofRecords.has(g)) }));
        // A `RolesGuard` lets everybody through where no `@Roles` says who may pass.
        const named = [...own, ...found].some((d) => d.name === 'Roles');
        if (usesRoles && !named) for (const g of guards) if (/\bRoles?Guard\b/.test(g.text)) g.role = /role|admin|permission|owner|polic|acl|abilit/i.test(g.text.replace(/\bRoles?Guard\b/g, ''));
        const isPublic = found.some((d) => /^(?:Public|SkipAuth|AllowAnonymous|IsPublic)$/.test(d.name));
        if (!isPublic && (global || matches(path, verb.name, className))) guards.push({ text: 'module guard', login: true, role: false, owner: false });
        add({ mod, node: m, nest: verb.node, receiver: className, method: verb.name.toLowerCase(), path, guards, handler: { mod, node: m, owner: className }, name: String((m.key as AstNode).name ?? ''), middleware: '', mounted: !isPublic });
      }
    });
  }
}

function decorators(mod: ParsedModule, n: AstNode) {
  return ((n.decorators as AstNode[] | undefined) ?? []).map((d) => {
    const e = d.expression as AstNode;
    const list = (e.arguments as AstNode[] | undefined) ?? [];
    return { name: String(((e.callee as AstNode | undefined) ?? e).name ?? ''), node: d, text: textOf(mod, d), arg: getStringValue(list[0]) ?? '' };
  });
}

/** `Object.assign(await repo.findOne(id), dto)` while no ValidationPipe strips what the DTO does not declare. */
function mergedIntoRecord(mods: ParsedModule[], out: AccessModelResult['detections']) {
  for (const mod of mods) {
    if (!/Object\.assign\(/.test(mod.file.content) || !/@Injectable|@Controller/.test(mod.file.content)) continue;
    for (const fn of [...mod.methodsByOwner.values()].flatMap((m) => [...m.values()])) {
      const text = uncommented(textOf(mod, fn.node));
      const records = [...text.matchAll(/\b(\w+)\s*=\s*await\s+[\w.]*(?:repo\w*|model)\.find\w*\(/gi)].map((m) => m[1]);
      const dtos = ((fn.node.params as AstNode[]) ?? []).map((p) => textOf(mod, p)).filter((t) => /:\s*(?:\w*Dto|any|Partial<)/.test(t)).map((t) => /\w+/.exec(t)![0]);
      if (!records.length || !dtos.length) continue;
      walkAst(fn.node, (n) => {
        if (n.type !== 'CallExpression' || textOf(mod, n.callee as AstNode) !== 'Object.assign') return;
        const [target, ...sources] = args(n).map((a) => textOf(mod, a));
        if (!records.includes(target) || !sources.some((x) => dtos.includes(x))) return;
        const line = nodeLine(n);
        out.push({ covers: () => false, finding: { ...extendedFinding('BE-MASS-ASSIGNMENT', line), engine: ENGINE, file: mod.file.path, line, evidence: buildCodeEvidence(mod.file, line, ENGINE, { note: 'The request object is merged into the stored record' }) } });
      });
    }
  }
}

/** `dto.organizationId ?? user.organizationId`: the caller's own tenant is only the fallback, the client's choice wins. */
function tenantFromClient(mods: ParsedModule[], out: AccessModelResult['detections']) {
  const KEY = /^(?:tenant|org|organi[sz]ation|workspace|company|account|owner|user)_?id$/i;
  for (const mod of mods) {
    if (!/\?\?|\|\||\?[^:]+:/.test(mod.file.content)) continue;
    const byRole: AstNode[] = [];
    walkAst(mod.ast, (n) => {
      if (isFunction(n) && ROLE_TEST.test(textOf(mod, n))) byRole.push(n);
      const choice = n.type === 'ConditionalExpression';
      if (!choice && (n.type !== 'LogicalExpression' || !/^(?:\?\?|\|\|)$/.test(String(n.operator)))) return;
      const left = unwrapTsExpr((choice ? n.test : n.left) as AstNode)!;
      const right = (choice ? n.alternate : n.right) as AstNode;
      const name = left.type === 'Identifier' ? String(left.name) : null;
      const key = name ?? getMemberName(left);
      if (!key || !KEY.test(key)) return;
      // `userId ? parseInt(userId) : req.user.id`: the choice has to use the very value it asks for.
      if (choice && !textOf(mod, n.consequent as AstNode).includes(textOf(mod, left))) return;
      // An administrator may name somebody else.
      if (byRole.some((fn) => nodeLine(fn) <= nodeLine(n) && (fn.loc?.end.line ?? 0) >= nodeLine(n))) return;
      const handed = name !== null && new RegExp(`@(?:Query|Param|Body)\\(\\s*['"]${name}['"]|\\{[^{}]*\\b${name}\\b[^{}]*\\}\\s*=\\s*(?:req|request)\\.(?:query|body|params)\\b`).test(mod.file.content);
      const from = name === null ? textOf(mod, left.object as AstNode) : handed ? 'query' : '';
      const own = textOf(mod, right).replace(/!/g, '');
      if (!/(?:^|\.)(?:body|query|params|dto|input|data|payload|\w+Dto)$/.test(from)) return;
      if (!/^(?:(?:req|request|ctx(?:\.state)?|this\.req(?:uest)?)\??\.(?:user|session|auth)|(?:current|auth)?_?user|session(?:\??\.user)?|principal|caller)\??\.\w*id$/i.test(own)) return;
      const line = nodeLine(n);
      out.push({ covers: (at, l) => at === mod.file.path && l === line, finding: {
        ...extendedFinding('BE-MISSING-AUTHZ', line),
        ruleId: 'BE-BOLA-IDOR', cweId: 'CWE-639', vulnFamily: 'bola-idor', sinkKey: `bola:tenant:line:${line}`,
        title: 'Owner or Tenant Taken From the Client Before the Session',
        engine: ENGINE, file: mod.file.path, line,
        evidence: buildCodeEvidence(mod.file, line, ENGINE, { note: 'The client value wins over the signed-in identity' }),
      } });
    });
  }
}

/** The role stands before the client's own object, and a payment event is applied as often as it arrives. */
function trustsTheClient(r: Route, facts: { kind: string; params: string }, out: AccessModelResult['detections']) {
  const { mod, node } = r.handler;
  const emit = (rule: 'BE-MASS-ASSIGNMENT' | 'BE-WEBHOOK-REPLAY', line: number, note: string) => out.push({ covers: () => false, finding: {
    ...extendedFinding(rule, line), engine: ENGINE, file: mod.file.path, line, evidence: buildCodeEvidence(mod.file, line, ENGINE, { note }),
  } });
  const sent = new Set([...r.own.matchAll(/\b(\w+)\s*(?::[^=\n]+)?=\s*(?:await\s+)?(?:req|request|ctx\.request|c\.req)\.(?:body\b|json\(\))\s*(?:as\s[^;\n]+)?[;\n]/g)].map((m) => m[1]).concat('req.body', 'request.body', 'ctx.request.body'));
  if (facts.kind === 'action') for (const p of (node.params as AstNode[]) ?? []) if (p.type === 'Identifier') sent.add(String(p.name));
  if (changesData(r.text) || /\.push\(/.test(r.text)) for (const n of overriddenByClient(node, mod.file.content, sent)) emit('BE-MASS-ASSIGNMENT', nodeLine(n), 'The object the client sends is spread after the value the server set');
  const at = creditsTwice(r.own, r.text);
  if (at >= 0) emit('BE-WEBHOOK-REPLAY', nodeLine(node) + uncommentedLine(textOf(mod, node), r.own, at), 'The event id is not remembered');
}

/** Line of a position in the comment-free text, counted in the original. */
function uncommentedLine(original: string, own: string, at: number): number {
  const word = /^['"`][\w.]+['"`]/.exec(own.slice(at))?.[0] ?? '';
  return original.split('\n').findIndex((l) => uncommented(l).includes(word));
}

/** An owner guard that waves everybody through for a record without an owner: `if (!album.ownerId) return true`. */
function ownerless(mods: ParsedModule[], out: AccessModelResult['detections']) {
  for (const mod of mods) {
    if (!/Owner\w*(?:Guard|Middleware)|(?:is|check|require|ensure)\w*Owner/.test(mod.file.content)) continue;
    for (const fn of [...mod.functionsByName.values(), ...[...mod.methodsByOwner.values()].flatMap((m) => [...m.values()])]) {
      if (!/owner/i.test(`${fn.name} ${fn.ownerObject ?? ''}`)) continue;
      walkAst(fn.node, (n) => {
        if (n.type !== 'IfStatement') return;
        if (!/^!\s*\w+\??\.(?:\w*(?:owner|creator|author|user)_?Id|owner|creator)$/i.test(textOf(mod, n.test as AstNode)) || !/^\{?\s*return\s+(?:true|next\(\))/.test(uncommented(textOf(mod, n.consequent as AstNode)))) return;
        const line = nodeLine(n);
        if (out.some((d) => d.finding.file === mod.file.path && d.finding.line === line)) return;
        out.push({ covers: () => false, finding: { ...extendedFinding('BE-MISSING-AUTHZ', line), title: 'Owner Check Passes Everybody for Records Without an Owner', engine: ENGINE, file: mod.file.path, line, evidence: buildCodeEvidence(mod.file, line, ENGINE, { note: 'A record nobody owns is open to everybody' }) } });
      });
    }
  }
}
