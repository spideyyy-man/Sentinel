/**
 * The Python counterpart of `jsAccessModel`: every route with the sign-in and role checks that apply to it
 * (decorators, dependencies, `before_request`, mixins, an early return in the handler, helpers), compared
 * with the other routes of the same project.
 */
import type { PyAstNode, PyCall } from './pythonAstParser';
import { codeLines, extractConstString, getDottedName, walkPyAst } from './pythonAstParser';
import { refusingConditions } from './pythonCallerClaims';
import { appCovers, appMiddleware, CALLER_DEPENDENCY, resolvePythonCallable, TOOL_DEPENDENCY, type PyFunctionSymbol, type PyModuleInfo, type PythonProjectGraph } from './pythonModuleGraph';

const TEST_PATH = /(?:^|\/)(?:tests?|migrations?|alembic|scripts?|examples?)\/|(?:^|\/)(?:test_\w+|conftest|\w+_test)\.py$/i;
const AUTH_NAME = /auth|login|logged|token|jwt|permission|role|admin|owner|current_?user|get_user|principal|api_?key|require|credential|protected|secur|session_user|super_?user|staff|current_/i;
/** What tells who is calling. */
const ASKS = /\bsession\s*\[|\bsession\.get\b|\bin\s+(?:flask\.)?session\b|current_?user|current_?identity|get_jwt|\brequest\.(?:user|headers|cookies|COOKIES|META|session|auth|authorization)\b|\bself\.request\.user\b|\bg\.(?:\w*user\w*|identity)\b|Authorization|api[_-]?key|jwt\.decode|\bauthenticate\b|\blogged_?in\b/i;
const REFUSES = /\babort\s*\(|\bredirect\s*\(|\b40[13]\b|\braise\b|unauthori[sz]ed|forbidden|permission\s*denied/i;
const ROLE_TEST = /\b(?:if|elif|while|assert|return)\b[^\n]*(?:is_?admin|is_?staff|is_?super_?user|\brole|\badmin|permissions?|privileges?|scopes?)\w*(?:['"]\])?[\])]*\s*:|(?:is_?admin|is_?staff|is_?super_?user|\brole|\badmin|permissions?|privileges?|scopes?)\w*['"\])]*\s*(?:[=!]=|\b(?:not\s+)?in\b|\band\b|\bor\b)|\bnot\s+[\w.]*(?:is_?admin|\.admin|is_?staff|is_?super_?user)|has_perm|has_role|check_?(?:role|admin|rights?)\b|require_?(?:role|admin)|admin_required|admin_only/i;
const OWNER_WORD = /(?:owner|user|author|creat(?:or|ed_by)|account|customer|tenant|org\w*|sender|recipient|sub)(?:_?id|_?name)?/i;
const CHANGE = /\bDELETE\s+FROM\b|\bINSERT\s+(?:OR\s+\w+\s+)?INTO\b|\bUPDATE\s+[\w"'`{}.]+\s+SET\b|\bdb\.session\.(?:add|delete|merge)\s*\(|\bsession\.(?:add|delete|merge)\s*\(|\bdb\.(?:add|delete)\s*\(|\.objects\.\w*create\w*\(|\.(?:save|delete|insert_one|insert_many|update_one|update_many|delete_one|delete_many|bulk_create|create)\s*\(|\.(?:query|objects)\b.{0,80}\.(?:delete|update)\(/i;
/** `body.update({...})` on a dict or a digest changes no record. */
const RECORD_CHANGE = /\b(?:DELETE\s+FROM|UPDATE\s+\w+\s+SET)\b|\.(?:delete|delete_one|update_one)\s*\(|(?<!\b(?:\w*(?:body|data|payload|params|headers|kwargs|config|settings|context|ctx|result|response|info|state|values|meta|details?|options|env|dict|map|hash\w*|digest|hmac|md5|sha\d*)))\.update\s*\(/i;
const READ = /\bSELECT\s|\.query\b|\.objects\b|\.(?:find|find_one|execute|scalars|first_or_404|get_or_404|fetchall|fetchone)\s*\(|\bselect\(/i;
const CLIENT_VALUE = /\brequest\.(?:GET|POST|args|form|json|data|values|query_params|get_json|view_args|DELETE|PUT|files)\b|\bparse_args\(\)|\bapi\.payload\b/;
const WIPES = /\bos\.(?:remove|unlink)\(|rmtree\(|drop_all\(|drop_database\(|\bDROP\s+TABLE\b|\bTRUNCATE\b|\bDELETE\s+FROM\s+\w+\s*;?\s*['"]|init_?db|reset_?db/i;
const PUBLIC = /log_?-?(?:in|out)|sign_?-?(?:in|up|out)|regist(?:er|ration)|oauth|authori[sz]e\b|authenticat|saml|\bsso|callback|hook|forg[eo]t|password|passwd|verif|confirm|activat|contact|subscri|newsletter|public|health|\bping|csrf|captcha|token|refresh|install|search|guest|feedback|comment|vote|track/i;
/** A new account with a password its owner chose, whatever the route is called. */
const OPENS_ACCOUNT = /\bcreate_user\s*\(|(?=[\s\S]*(?:\bhash\w*\(|\w_hash\w*\(|\bmake_password\(|\.set_password\())(?=[\s\S]*(?:\b(?:User|Account|Member|Customer)\w*(?:\.objects\.create)?\(|\bINSERT\s+INTO\s+["'`]?(?:users?|accounts?|members?|customers?)\b))/i;
const SIGN_UP = /\/(?:users?|accounts?|members?|customers?)\/?$/i;
export const PERSONAL = /(?:^|\/)(?:(?:all|get|list)[_-])?(?:users?|accounts?|customers?|orders?|invoices?|payments?|messages?|patients?|employees?|transactions?|wallets?|profile)(?:\/|$)/i;
const CATALOGUE = /\/(?:products?|items?|articles?|posts?|reviews?|comments?|categor(?:y|ies)|tags?|menus?|books?)(?:\/[<{][^/]*)?\/?$/i;
/** `/me/keys/{id}`: the caller's own corner, also inside an administration package. */
const OWN_PATH = /(?:^|\/)(?:me|my|self)(?:\/|$)/i;
/** `remove(user_id=request.user.id, pk=pk)` */
const KEYED_BY_CALLER = /\b(?:user|owner|account|member|author|tenant)_?id\s*=\s*(?:request\.user|current_user|g\.user|session\b)/i;
/** A path that names a person's record, with the id after it. */
const PERSONAL_PATH = /\/(?:users?|accounts?|customers?|patients?|employees?|members?|profiles?|clients?)\/(?:\w+\/)?[<{:]/i;
const ADMIN_PATH = /(?:^|[/_.-])(?:admin|administration|backoffice|superadmin)(?:[/_.\s-]|$)/i;
const PRIVILEGE = 'role|roles|is_admin|isAdmin|admin|is_staff|is_superuser|permissions';

export interface AccessFinding { kind: 'open' | 'admin' | 'reset' | 'idor' | 'mass' | 'price' | 'scope' | 'personal'; mod: PyModuleInfo; line: number; from: number; to: number; reaches: string }

interface Route {
  mod: PyModuleInfo; fn: PyFunctionSymbol; path: string; methods: string[];
  guards: string[]; own: string; body: string; text: string; callers: string[]; injected: string[]; login: boolean; role: boolean; inline: boolean;
}

export function findRouteAccessGaps(graph: PythonProjectGraph): AccessFinding[] {
  const mods = [...graph.modules.values()].filter((m) => m.parsed.ok && m.parsed.ast && !TEST_PATH.test(m.file.replace(/\\/g, '/')));
  const modOf = (f: PyFunctionSymbol) => graph.modules.get(f.file);
  const strip = (t: string) => t.replace(/("""|''')[\s\S]*?\1/g, '""').replace(/(^|\s)#[^\n]*/g, '$1');
  const source = (f: PyFunctionSymbol) => strip((modOf(f) ? codeLines(modOf(f)!.parsed) : []).slice(f.line - 1, f.endLine).join('\n'))
    .split('\n').filter((l) => !/^\s*(?:print|log(?:ger|ging)?\.\w+)\s*\(.*\)\s*$/.test(l)).join('\n');
  const cache = new Map<string, string>();
  const reach = (fn: PyFunctionSymbol, depth = 2, seen = new Set<string>()): string => {
    if (seen.has(fn.id) || seen.size > 30) return '';
    if (depth === 2 && cache.has(fn.id)) return cache.get(fn.id)!;
    seen.add(fn.id);
    let text = source(fn);
    if (depth > 0) {
      walkPyAst(fn.node, (n) => {
        if (n._type !== 'Call') return;
        const name = getDottedName((n as PyCall).func);
        const target = name ? resolvePythonCallable(graph, fn.file, name, fn.className).fn : undefined;
        if (target) text += `\n${reach(target, depth - 1, seen)}`;
        return;
      });
    }
    if (depth === 2) cache.set(fn.id, text);
    return text;
  };

  // `@bp.before_request` and `bp.before_request(check)`; keyed by the blueprint's variable name, `*` for the application.
  const hooks = new Map<string, string>();
  for (const mod of mods) {
    const hook = (receiver: string, everywhere: boolean, fn: PyFunctionSymbol | undefined) => {
      if (!fn) return;
      const text = `${fn.decorators.map((d) => d.dottedName).join(' ')}\n${reach(fn)}`;
      if (!/login_required|auth_required/.test(text) && !(ASKS.test(text) && REFUSES.test(text))) return;
      hooks.set(everywhere || /^(?:app|application)$/.test(receiver) ? '*' : receiver, text);
    };
    for (const fn of mod.allFunctions) {
      const d = fn.decorators.find((x) => /(?:\.before_(?:app_)?request|\.middleware)$/.test(x.dottedName));
      if (d) hook(d.dottedName.split('.')[0], /before_app|middleware/.test(d.dottedName), fn);
    }
    walkPyAst(mod.parsed.ast!, (n) => {
      if (n._type !== 'Call') return;
      const name = getDottedName((n as PyCall).func) || '';
      const arg = (n as PyCall).args[0];
      if (/^\w+\.before_(?:app_)?request$/.test(name) && arg) hook(name.split('.')[0], /before_app/.test(name), resolvePythonCallable(graph, mod.file, getDottedName(arg) || '').fn);
      return;
    });
    if (/LoginRequiredMiddleware/.test(mod.parsed.content) && /\bMIDDLEWARE\b/.test(mod.parsed.content)) hooks.set('*', 'login_required');
    if (/DEFAULT_PERMISSION_CLASSES[\s\S]{0,120}IsAuthenticated/.test(mod.parsed.content)) hooks.set('*', 'IsAuthenticated');
  }

  // Middleware that turns away whoever does not identify themselves, for the application it is added to.
  const gates = appMiddleware(graph.modules).filter((m) => ASKS.test(m.text) && REFUSES.test(m.text));

  /** The text of a dependency that turns strangers away, itself or through what it depends on: `rows = Depends(own_rows)`, `own_rows(user = Depends(signed_in))`. */
  const askedBy = (file: string, name: string, seen = new Set<string>()): string => {
    const { fn: target, cls } = resolvePythonCallable(graph, file, name);
    const check = target ?? cls?.methods.get('__call__');
    if (!check || seen.has(check.id)) return '';
    seen.add(check.id);
    let body = reach(check);
    let scheme = false;
    const deeper: string[] = [];
    for (const { inner } of dependsOn(check)) {
      if (isSecurityScheme(graph, check.file, inner)) scheme = true;
      else deeper.push(askedBy(check.file, inner, seen));
    }
    body += deeper.filter(Boolean).map((t) => `\n${t}`).join('');
    return deeper.some(Boolean) || ((scheme || ASKS.test(body)) && REFUSES.test(body)) ? body : '';
  };

  const routes: Route[] = [];
  const add = (fn: PyFunctionSymbol, path: string, methods: string[], markers: string[], receiver: string, callers: string[] = [], injected: string[] = [], dependencies: { name: string; file: string }[] = []) => {
    const mod = modOf(fn);
    if (!mod || !mods.includes(mod)) return;
    const own = source(fn);
    const text = reach(fn);
    const guards = [...markers];
    let guardText = markers.join(' ');
    for (const d of fn.decorators) {
      const target = resolvePythonCallable(graph, fn.file, d.dottedName).fn;
      const body = target ? reach(target) : '';
      if (!target || !ASKS.test(body) || !REFUSES.test(body)) continue;
      guards.push(d.rawName);
      guardText += `\n${body}`;
    }
    for (const key of ['*', receiver]) if (hooks.has(key)) {
      guards.push(`hook ${key}`);
      guardText += `\n${hooks.get(key)}`;
    }
    for (const g of gates) if (appCovers(graph.modules, g.appFile, mod.file)) {
      guards.push(g.cls.name);
      guardText += `\n${g.text}`;
    }
    // A dependency counts for what it does, whatever it is called.
    for (const d of dependencies) {
      const body = askedBy(d.file, d.name);
      if (!body) continue;
      guards.push(d.name);
      guardText += `\n${body}`;
    }
    // Rows a dependency already narrowed to the caller answer for the caller.
    const narrowed = narrowedParams(graph, fn);
    // `if 'user_id' not in session: return redirect(...)` at the start of the handler, or a helper that aborts.
    const inline = ASKS.test(text) && (REFUSES.test(own) || /return[^\n]*(?:error|log ?in|denied|missing)/i.test(own) || /\babort\s*\(|\braise\b/.test(text));
    const first = (fn.node.body?.[0] as PyAstNode | undefined)?.lineno ?? fn.line;
    const body = strip(codeLines(mod.parsed).slice(first - 1, fn.endLine).join('\n'));
    routes.push({ mod, fn, path, methods, guards, own, body, text, callers: [...callers, ...narrowed], injected, inline, login: guards.length > 0 || inline, role: ROLE_TEST.test(guardText) || /admin|staff|role|superuser|perm|\brequires?\b|\bcan_|allow(?!any)|polic|owner/i.test(markers.join(' ')) || ROLE_TEST.test(text) });
  };
  const known = new Set<string>();
  for (const r of graph.routes) {
    if (!r.handlerFunction) continue;
    known.add(r.handlerFunction.id);
    if (r.serviceOnly) continue;
    const markers = [...r.authMarkers.filter((m) => m !== 'AllowAny'), ...r.dependencyCallables.filter((d) => AUTH_NAME.test(d.name)).map((d) => d.name), ...r.unresolvedAuthHelperNames];
    const on = r.decorators.find((d) => /\.(?:route|get|post|put|patch|delete|api_route)$/.test(d.dottedName))?.dottedName.split('.')[0] ?? '';
    add(r.handlerFunction, r.path, r.methods, markers, on, r.callerParams, r.injectedParams, r.dependencyCallables.filter((d) => !AUTH_NAME.test(d.name) || /^(?:\w+\.)*(?:require|check|verify)_(?!.*(?:auth|user|login|token|session|jwt))/i.test(d.name)));
  }
  // Flask-RESTful, Flask-RESTX and MethodView: one class per path, one method per verb.
  for (const mod of mods) {
    for (const cls of mod.classes.values()) {
      if (!cls.bases.some((b) => /(?:^|\.)(?:Resource|MethodView)$/.test(b))) continue;
      const d = cls.decorators.find((x) => /\.route$/.test(x.dottedName));
      const registered = new RegExp(`(?:add_resource|as_view)[^\\n]*`, 'g');
      const line = mods.flatMap((m) => m.parsed.content.match(registered) ?? []).find((l) => new RegExp(`\\b${cls.name}\\b`).test(l)) ?? '';
      const path = extractConstString(d?.callNode?.args[0]) ?? /['"](\/[^'"]*)['"]/.exec(line)?.[1] ?? `/${cls.name.replace(/(?:Resource|View|Api)$/i, '').toLowerCase()}`;
      const classGuards = getClassDecorators(cls.classAttributes.get('decorators') ?? cls.classAttributes.get('method_decorators'));
      for (const [name, fn] of cls.methods) {
        if (!/^(?:get|post|put|patch|delete)$/.test(name) || known.has(fn.id)) continue;
        const markers = fn.decorators.filter((x) => AUTH_NAME.test(x.rawName)).map((x) => x.rawName);
        add(fn, path, [name.toUpperCase()], [...classGuards, ...markers], '');
      }
    }
  }

  const out: AccessFinding[] = [];
  const report = (kind: AccessFinding['kind'], r: Route, line = r.fn.line) => out.push({ kind, mod: r.mod, line, from: r.fn.line, to: r.fn.endLine, reaches: r.text });
  const oneAccount = hasOneAccount(graph);
  const guarded = routes.filter((r) => r.login && !PUBLIC.test(`${r.path} ${r.fn.name}`));
  const code = mods.map((m) => m.parsed.content).join('\n');
  const knowsRoles = /\bis_admin\b|\bis_staff\b|\bis_superuser\b|\brole\b\s*(?:=|['"]\s*[\]:)])|\.admin\b/i.test(code);
  // A file that starts its own server and imports nothing of the project is an application of its own.
  const local = new Set(mods.map((m) => m.file.replace(/^.*\//, '').replace(/\.py$/, '')));
  const standsAlone = (m: PyModuleInfo) => [...m.routerInstances.values()].some((i) => i.kind === 'Flask' || i.kind === 'FastAPI') && ![...m.imports.values()].some((i) => i.rawModule.startsWith('.') || local.has(i.rawModule.split('.')[0]));
  // A guard used on admin pages only is the staff sign-in.
  const isStaff = (guard: string) => {
    const at = routes.filter((r) => r.guards.includes(guard));
    return at.length >= 4 && at.filter((r) => ADMIN_PATH.test(`${r.path} ${r.fn.name}`)).length >= 0.8 * at.length;
  };

  const signsIn = routes.some((r) => /log_?-?in|sign_?-?in/i.test(`${r.path} ${r.fn.name}`) && /passw|\bpwd\b/i.test(r.text));

  for (const r of routes) {
    const about = `${r.path} ${r.fn.name}`;
    const changes = CHANGE.test(r.text);
    const isPublic = PUBLIC.test(about);

    const cost = /\b(\w*(?:total|amount|price)\w*)\s*=\s*(?:\w+\(\s*)?(?:data|payload|body|request\.\w+)(?:\.get\(|\[)\s*['"]\w*(?:total|amount|price)[^\n]*/i.exec(r.own);
    // `parse(form.get("price"), default=item["price"])`: the server knows the price and still prefers the one it is sent.
    const knowsPrice = !!cost && /['"]\w*price\w*['"][^\n]*(?:\bor\b|default\s*=|,)\s*\w+(?:\[['"]|\.)\w*price/i.test(cost[0]);
    if (cost && !r.role && changes && /order|checkout|purchase|\bbuy/i.test(about) && r.own.split(new RegExp(`\\b${cost[1]}\\b`)).length > 2 && (knowsPrice || !/SELECT[^;]{0,80}price|\.price\b/i.test(r.text))) report('price', r, lineOf(r, /(?:total|amount|price)\w*\s*=/i));
    if (!r.role) massAssignment(graph, r, changes, (line) => report('mass', r, line));

    // One person's contact or bank details for whoever names an id, in an application that never asks who is calling.
    if (!r.login && !routes.some((x) => x.login && (x.mod === r.mod || !standsAlone(r.mod))) && !isPublic && personalRecord(r)) { report('personal', r); continue; }

    if (!r.login) {
      if (/reset|setup|init|seed|wipe|clear|purge|drop|del(?:ete)?_?(?:all|items)/i.test(about) && WIPES.test(r.text)) {
        report('reset', r, lineOf(r, WIPES));
        continue;
      }
      if (signsIn && guarded.length < 2 && !isPublic && !ASKS.test(r.text) && strangersRecord(r)) { report('open', r); continue; }
      // The log of the application, or a file behind an administration address.
      if (guarded.length > 1 && !isPublic && !ASKS.test(r.text) && LOG_FILE.test(r.text)) { report('open', r); continue; }
      // Without a sign-in anywhere the application may be public by design.
      if (isPublic || guarded.length < 2 || ASKS.test(r.text)) continue;
      if (r.methods.includes('POST') && (SIGN_UP.test(r.path) || (/passw/i.test(r.own) && (/create|add|new|join/i.test(about) || (OPENS_ACCOUNT.test(r.own) && !ADMIN_PATH.test(about)))))) continue;
      const personal = !CATALOGUE.test(r.path) && PERSONAL.test(r.path.replace(/<[^>]*>|\{[^}]*\}/g, ''));
      if (ADMIN_PATH.test(about) && (changes || READ.test(r.text))) report('open', r);
      else if (changes && (r.methods.some((m) => m !== 'GET') || CLIENT_VALUE.test(r.own) || r.fn.params.length > 0 || /del|remove/i.test(about))) report('open', r);
      else if (!changes && personal && READ.test(r.text)) report('open', r);
      continue;
    }
    if (!r.guards.some((g) => /admin|staff|superuser/i.test(g)) && !ADMIN_PATH.test(about)) {
      const foreign = foreignScope(r);
      if (foreign >= 0) { report('scope', r, r.fn.line + foreign); continue; }
      const known = ownerNeverAsked(graph, r);
      if (known) { report('idor', r); continue; }
    }
    if (r.role) continue;
    if (ADMIN_PATH.test(`${about} ${r.mod.file}`) && !OWN_PATH.test(r.path) && (ADMIN_PATH.test(about) || !KEYED_BY_CALLER.test(r.own))) {
      if (knowsRoles && !isPublic && !r.guards.some(isStaff) && (changes || READ.test(r.text))) report('admin', r);
      continue;
    }
    if (isPublic) continue;
    // Lines that only ask whether somebody is signed in say nothing about whose record this is.
    const used = r.text.split('\n').filter((l) => !/^\s*(?:if|elif)\b[^\n]*:\s*$/.test(l) || (/[=!]=/.test(l) && OWNER_WORD.test(l) && !/[=!]=\s*(?:True|False|None|['"])/.test(l))).join('\n');
    const byDependency = r.callers.some((p) => new RegExp(`\\b${p}\\b`).test(r.body)) || r.guards.length > 0 && r.fn.params.some((p) => /^(?:current_?user|user|me|identity|principal|token_data|claims|username_from_token)$/i.test(p) && new RegExp(`\\b${p}\\b`).test(r.own.split('\n').slice(1).join('\n').replace(/^[^\n]*Depends[^\n]*$/gm, '')));
    const usesCaller = ASKS.test(used) || byDependency;
    // `creator = User.objects.get(id=request.POST['creator_id'])`: the client says who is acting.
    const actor = /request\.(?:POST|form|json|data|get_json\(\))(?:\.get\(|\[)\s*['"](?:user|owner|creator|author|sender|account|customer)_?id['"]/;
    if (changes && actor.test(r.own) && !comparesOwner(r.text)) {
      report('idor', r, lineOf(r, actor));
      continue;
    }
    if (usesCaller || oneAccount) continue;
    const keyed = CLIENT_VALUE.test(r.own) || r.fn.params.some((p) => !r.injected.includes(p) && !/^(?:self|request|db|session|current_?user|user|token)$/.test(p));
    if (!keyed) continue;
    if (RECORD_CHANGE.test(r.text)) report('idor', r);
    else if (!changes && /\b(?:api_key|secret|password|token|email|balance|private)\b/i.test(r.own) && /\bWHERE\b|filter|\.get\(/i.test(r.text) && READ.test(r.text)) report('idor', r);
  }
  return out;
}

const LOG_FILE = /\b(?:open|send_file|FileResponse|read_text|Path)\(\s*(?:[\w.]*\blog_?(?:file|path)\w*|['"][^'"\n]*\.log['"])/i;

/** An account deleted, or a record with its owner written on it returned, for the id in the request: in an application where people sign in. */
function strangersRecord(r: Route): boolean {
  if (!CLIENT_VALUE.test(r.own) && !/[<{]/.test(r.path)) return false;
  return /\bDELETE\s+FROM\s+["'`]?(?:users?|accounts?|members?|customers?)\b[^\n]*\bWHERE\b|\b(?:User|Account|Member|Customer)\.(?:query|objects)\b[^\n]*\.delete\(/i.test(r.own) ||
    /\bSELECT\s[^\n]*\b(?:owner|user|author|customer|account)_?id\b[^\n]*\bFROM\s+\w*(?:notes?|messages?|orders?|invoices?|documents?|files?|payments?|transactions?|tickets?|addresses|records?|reports?)\s+WHERE\s+(?:\w+\.)?id\s*=/i.test(r.own) && !/public|published|visib|shared/i.test(r.own);
}

/** Parameters filled by a dependency: `rows = Depends(own_rows)` and `rows: Annotated[Query, Depends(own_rows)]`. */
function dependsOn(fn: PyFunctionSymbol): { param: string; inner: string }[] {
  const { posonlyargs = [], args = [], kwonlyargs = [] } = fn.node.args;
  return [...posonlyargs, ...args, ...kwonlyargs].flatMap(({ arg: param, annotation }) => {
    let inner: string | null = null;
    for (const node of [annotation, fn.paramDefaults[param]]) if (node) walkPyAst(node, (n) => {
      const depends = n._type === 'Call' && /(?:^|\.)(?:Depends|Security)$/.test(getDottedName((n as PyCall).func) || '') ? (n as PyCall).args[0] : undefined;
      inner ??= getDottedName(depends?._type === 'Call' ? (depends as PyCall).func : depends);
    });
    return inner ? [{ param, inner }] : [];
  });
}

/** Parameters holding records a dependency already looked up for the caller: `own_rows(user = Depends(signed_in))`. */
export function narrowedParams(graph: PythonProjectGraph, fn: PyFunctionSymbol): string[] {
  const caller = (file: string, name: string, depth: number): boolean => {
    if (isSecurityScheme(graph, file, name) || (CALLER_DEPENDENCY.test(name) && !TOOL_DEPENDENCY.test(name))) return true;
    const target = resolvePythonCallable(graph, file, name).fn;
    return !!target && depth < 4 && dependsOn(target).some((d) => caller(target.file, d.inner, depth + 1));
  };
  return dependsOn(fn).filter(({ inner }) => {
    const target = resolvePythonCallable(graph, fn.file, inner).fn;
    const asked = target ? dependsOn(target).filter((d) => caller(target.file, d.inner, 0)) : [];
    return asked.some((d) => new RegExp(`\\b${d.param}\\b`).test(codeLines(graph.modules.get(target!.file)!.parsed).slice((target!.node.body[0]?.lineno ?? target!.line) - 1, target!.endLine).join('\n')));
  }).map((d) => d.param);
}

/** `token_scheme = APIKeyHeader(name="Authorization")`, here or in the module it is imported from. */
function isSecurityScheme(graph: PythonProjectGraph, file: string, name: string): boolean {
  const imp = graph.modules.get(file)?.imports.get(name);
  const value = graph.modules.get(imp?.resolvedFile ?? file)?.topLevelAssigns.get(imp?.resolvedSymbol || imp?.importedName || name)?.value;
  return value?._type === 'Call' && /(?:^|\.)(?:APIKey(?:Header|Cookie|Query)|HTTP(?:Bearer|Basic|Digest)|OAuth2\w*|OpenIdConnect)$/.test(getDottedName((value as PyCall).func) || '');
}

/** The sign-in records that somebody signed in and not who: one password for the whole application, so no record has another owner. */
export function hasOneAccount(graph: PythonProjectGraph): boolean {
  const code = [...graph.modules.values()].filter((m) => !TEST_PATH.test(m.file.replace(/\\/g, '/'))).map((m) => m.parsed.content).join('\n');
  return /\bsession\[\s*['"](?:is_?)?(?:authenticated|authed|auth|logged_?in|admin)['"]\s*\]\s*=\s*True\b/i.test(code) &&
    !/\bsession\[\s*['"]\w*(?:user|uid|e?mail|account|member|customer)\w*['"]\s*\]\s*=|\blogin_user\s*\(|\bcurrent_user\b|\bget_jwt|\bjwt\.|\brequest\.user\b|\bg\.user\b/i.test(code);
}

const comparesOwner = (text: string) => new RegExp(`${OWNER_WORD.source}\\w*['"\\])]*\\s*[!=]=\\s*[\\w.]*(?:user|session|identity|g\\.)`, 'i').test(text) || new RegExp(`(?:user|session)[\\w.[\\]'"()]*\\s*[!=]=\\s*[\\w.]*${OWNER_WORD.source}`, 'i').test(text);

/** `org_id = form.get("org_id") or current_org()` that scopes a query: the client picks whose records, and nobody asks whether it belongs there. */
function foreignScope(r: Route): number {
  const pick = /\b((?:org|organi[sz]ation|tenant|company|workspace)_?(?:id|slug))\s*=(?!=)[^\n]*\brequest\.(?:args|form|values|GET|POST|json|data|query_params|get_json\(\))(?:\.get\(|\[)\s*['"]\1['"]/i.exec(r.own);
  if (!pick || !new RegExp(`\\b${pick[1]}\\s*=\\s*(?:\\?|%s|:\\w+|\\$\\d)|\\.(?:filter|filter_by|get)\\([^\\n]*\\b${pick[1]}\\s*==?\\s*${pick[1]}\\b`).test(r.own)) return -1;
  const name = new RegExp(`\\b${pick[1]}\\b`);
  if (refusingConditions(r.own).some((c) => name.test(c)) || new RegExp(`\\b\\w*(?:require|check|assert|ensure|verify|authori[sz]e|can_)\\w*\\([^\\n]*\\b${pick[1]}\\b`, 'i').test(r.own)) return -1;
  // A query that also joins the caller's memberships answers for itself.
  if (/\bJOIN\s+\w*member|\buser_?id\s*=\s*(?:\?|%s|:|session|current_user|request\.user)/i.test(r.own)) return -1;
  return lineOf(r, new RegExp(`\\b${pick[1]}\\s*=(?!=)[^\\n]*request`)) - r.fn.line;
}

/** The handler loads a record by the id in the address, looks at its owner column, changes it, and refuses nobody because of the owner. */
function ownerNeverAsked(graph: PythonProjectGraph, r: Route): boolean {
  const id = r.fn.params.find((p) => !r.injected.includes(p) && new RegExp(`[<{:](?:\\w+:)?${p}\\b`).test(r.path));
  if (!id) return false;
  const row = new RegExp(`\\b(\\w+)\\s*=(?!=)[^\\n]*\\([^\\n]*\\b${id}\\b`).exec(r.own)?.[1];
  if (!row || !new RegExp(`\\b${row}(?:\\[['"]|\\.)(?:owner|author|creator|created_by|user_id|account_id|customer_id)`, 'i').test(r.own)) return false;
  const changes = r.own.split('\n').filter((l) => RECORD_CHANGE.test(l));
  // `params.append(board_id)`, then `execute(sql, tuple(params))`
  const carried = [id, row, ...[...r.own.matchAll(new RegExp(`\\b(\\w+)\\.append\\(\\s*${id}\\b`, 'g'))].map((m) => m[1])].join('|');
  if (!changes.some((l) => new RegExp(`\\b(?:${carried})\\b`).test(l)) || changes.some((l) => ASKS.test(l))) return false;
  if (refusingConditions(r.own).some((c) => ASKS.test(c) || OWNER_WORD.test(c) || /\w+\([^)]*\b(?:session|user)/.test(c) || /\b(?:can|may|is|has|check|allow)\w*\(/i.test(c) || /member|perm|role/i.test(c))) return false;
  // `if user.admin or row.owner_id == user.id:` around the change, with the refusal in its `else`.
  const own = r.own.split('\n');
  const depth = (l: string) => /^\s*/.exec(l)![0].length;
  const wrapped = (at: number): boolean => {
    let limit = depth(own[at]);
    for (let i = at - 1; i >= 0 && limit > 0; i--) {
      if (!own[i].trim() || depth(own[i]) >= limit) continue;
      limit = depth(own[i]);
      if (/^\s*(?:if|elif)\b/.test(own[i]) && ASKS.test(own[i]) && (OWNER_WORD.test(own[i]) || /[!=]=/.test(own[i]))) return true;
    }
    return false;
  };
  if (own.every((l, i) => !RECORD_CHANGE.test(l) || wrapped(i))) return false;
  // A helper that is handed the record may do the asking.
  let asked = false;
  walkPyAst(r.fn.node, (n) => {
    if (asked || n._type !== 'Call') return;
    const handed = (n as PyCall).args.some((a) => new RegExp(`^(?:${id}|${row})\\b`).test(getDottedName(a) || ''));
    const name = getDottedName((n as PyCall).func) || '';
    if (!handed || /\.execute\w*$/.test(name)) return;
    const target = resolvePythonCallable(graph, r.fn.file, name, r.fn.className).fn;
    const body = target ? codeLines(graph.modules.get(target.file)!.parsed).slice(target.line - 1, target.endLine).join('\n') : '';
    if (target ? ASKS.test(body) : /can_|check|perm|auth|owner|require|ensure|verify/i.test(name)) asked = true;
  });
  return !asked;
}

const PERSON = /(?:\[\s*|\.get\(\s*|\.|['"{,\s])(e?mail|phone|address|dni|ssn|salary|balance|birth_?(?:date|day)|password|iban|passport|card_?number)\b/gi;
function personalRecord(r: Route): boolean {
  const id = r.fn.params.find((p) => !r.injected.includes(p) && new RegExp(`[<{:](?:\\w+:)?${p}\\b`).test(r.path));
  if (!id || /token|slug|uuid|code|hash/i.test(id) || !PERSONAL_PATH.test(r.path)) return false;
  // Whoever is calling is looked at, or the id has to equal something.
  if (ASKS.test(r.text) || new RegExp(`\\bif\\b[^\\n]*\\b${id}\\s*[!=]=|\\bif\\b[^\\n]*[!=]=\\s*${id}\\b`).test(r.own)) return false;
  if (!new RegExp(`\\[\\s*(?:int\\(|str\\()?${id}\\b|\\.get(?:_or_404)?\\([^\\n]*\\b${id}\\b|(?:execute|filter|filter_by|where)\\([^\\n]*\\b${id}\\b`).test(r.own)) return false;
  return new Set([...r.own.matchAll(PERSON)].map((m) => m[1].toLowerCase())).size > 1;
}

function lineOf(r: Route, pattern: RegExp): number {
  const at = codeLines(r.mod.parsed).slice(r.fn.line - 1, r.fn.endLine).findIndex((l) => pattern.test(l));
  return r.fn.line + Math.max(at, 0);
}

function getClassDecorators(node: PyAstNode | undefined): string[] {
  const names: string[] = [];
  walkPyAst(node, (n) => {
    const name = n._type === 'Name' || n._type === 'Attribute' ? getDottedName(n) : null;
    if (name && (AUTH_NAME.test(name) || /^can_/.test(name))) names.push(name);
    return !name;
  });
  return names;
}

/** A role or admin flag that comes with the request and is stored, or the whole request written over a record. */
function massAssignment(graph: PythonProjectGraph, r: Route, changes: boolean, report: (line: number) => void): void {
  if (!changes && !/__dict__\.update\(/.test(r.own)) return;
  const lines = r.own.split('\n');
  // The stripped text keeps its line count except for log lines and docstrings, so positions come from the file.
  const at = (pattern: RegExp) => lineOf(r, pattern);
  const picked = new RegExp(`\\b(${PRIVILEGE})\\s*=\\s*(?:data|payload|body|content|params|(?:flask\\.)?request\\.\\w+(?:\\([^)]*\\))?)\\s*(?:\\.get\\(\\s*|\\[\\s*)['"](?:${PRIVILEGE})['"]`);
  const hit = picked.exec(r.own);
  if (hit) {
    const uses = lines.filter((l) => new RegExp(`\\b${hit[1]}\\b`).test(l) && !picked.test(l));
    if (uses.length && !uses.some((l) => /\b(?:not\s+)?in\b|[!=]=/.test(l))) report(at(picked));
  }
  // `**request.POST.dict()`, `**data` where data is the whole request.
  const whole = /\b(\w+)\s*=\s*(?:dict\()?(?:request\.(?:POST|form)\.(?:dict|to_dict)\(|request\.(?:json\b(?!\.|\[)|get_json\([^)]*\)\s*(?:or\b[^\n]*)?$))/m.exec(r.own);
  if (whole) {
    const spread = new RegExp(`\\.(?:update|create)\\(\\s*\\*\\*${whole[1]}\\b|\\b[A-Z]\\w*\\(\\s*\\*\\*${whole[1]}\\b`);
    if (spread.test(r.own)) report(at(spread));
  }
  const overwrite = /\b\w*user\w*\.__dict__\.update\(/i;
  // `update({'email': ...})` or a dict filled field by field names what may change.
  const written = overwrite.exec(r.own) && /__dict__\.update\(\s*(\w+)/.exec(r.own)?.[1];
  if (written && new RegExp(`\\b${written}\\s*=(?!\\s*(?:dict\\(\\)|\\{\\s*\\}))[^=][\\s\\S]{0,160}(?:request|form|data|payload|body)\\b`).test(r.own)) report(at(overwrite));
  // A request model that has the role among its fields: `body.role` written to the store.
  for (const [param, type] of Object.entries(r.fn.paramAnnotations)) {
    const cls = resolvePythonCallable(graph, r.fn.file, type).cls;
    if (!cls || !cls.bases.some((b) => /(?:BaseModel|Schema|SQLModel|Base)$/.test(b))) continue;
    const field = new RegExp(`\\b${param}\\.(?:role|roles|is_admin|is_superuser|is_staff)\\b(?!\\s*(?:[!=]=|\\bin\\b|not\\b))`);
    if (field.test(r.own)) report(at(field));
  }
}
