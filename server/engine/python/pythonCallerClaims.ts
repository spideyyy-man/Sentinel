/** What a handler takes from the caller as proof (cookies, a name, an address, a role) and which of the server's own secrets it hands back. */
import { codeLines, extractConstString, extractTargetIdentifiers, getDottedName, walkPyAst, type PyAssign, type PyAstNode, type PyCall, type PyDict } from './pythonAstParser';
import { isMcpEntry, resolvePythonCallable, servesMcpOverNetwork, type PyClassSymbol, type PyFunctionSymbol, type PyModuleInfo, type PythonProjectGraph } from './pythonModuleGraph';
import { resolve, rule, type Emit } from './pythonStructuralAnalyzer';
import { checkMoney, LOCKED, neverNegative, serialised } from './pythonMoneyRules';
import { checkSignInState } from './pythonSignInState';
import { checkTenantScope } from './pythonTenantScope';
import { checkSeeds, checkSignInRoute, checkTokenTrust } from './pythonTokenTrust';

const COOKIE_PROOF = () => rule('PY-COOKIE-IDENTITY', 'cookie-identity', 'Sign-in or role decided by a cookie the visitor can edit', 'Broken Authentication', 'CWE-565', 'High', 'Keep who is signed in, and the role, in a signed or server-side session.', 'Needs Review');
const PASSWORD_IGNORED = () => rule('PY-PASSWORD-IGNORED', 'password-ignored', 'Login succeeds without looking at the password', 'Broken Authentication', 'CWE-287', 'Critical', 'Verify the password against the stored hash before signing anybody in.', 'Needs Review');
const LOOSE_DOMAIN = (mail: boolean) => rule('PY-LOOSE-DOMAIN-CHECK', 'loose-domain-check', 'Domain check that any longer name also passes', mail ? 'Broken Authentication' : 'Improper Input Validation', mail ? 'CWE-287' : 'CWE-20', 'Medium', 'Compare the whole domain after the last "@", or test for the ending with its leading dot.', 'Needs Review');
const SHARED_LOGIN = () => rule('PY-SHARED-LOGIN', 'shared-login', 'One signed-in user kept for all callers', 'Broken Authentication', 'CWE-488', 'High', 'Keep the signed-in user in the session of each connection.', 'Needs Review');
const SECRET_OUT = () => rule('PY-INFO-EXPOSURE', 'secret-returned', "The server's own key or credential returned to the caller", 'Information Exposure', 'CWE-200', 'High', 'Leave keys, tokens and passwords of the server out of every reply.', 'Needs Review');
const DEAD_TEST = () => rule('PY-BROKEN-ACCESS', 'broken-access', 'Owner check never runs: UserPassesTestMixin is missing', 'Broken Access Control', 'CWE-862', 'High', 'Add UserPassesTestMixin before the view class, so that test_func is called.');
const UNOWNED_VIEW = () => rule('PY-IDOR-BOLA', 'idor-bola', 'Edit or delete view open to every user, not only the owner', 'Broken Object Level Authorization', 'CWE-639', 'High', 'Limit get_queryset() to the records of request.user, or add UserPassesTestMixin with an owner check.', 'Needs Review');
const FIRST_ONLY = () => rule('PY-IDOR-BOLA', 'idor-bola', 'Owner checked for the first record of a list, all of them changed', 'Broken Object Level Authorization', 'CWE-639', 'High', 'Check every record, or put the owner into the condition of the statement.', 'Needs Review');
const OPEN_RESET = () => rule('PY-RESET-WITHOUT-PROOF', 'reset-without-proof', 'Password reset for anyone who knows a user name', 'Broken Authentication', 'CWE-640', 'Critical', 'Send a one-time token to the address on file and require it.', 'Needs Review');
const HEADER_PRESENT = () => rule('PY-HEADER-PRESENCE-AUTH', 'header-presence-auth', 'Access granted to any request that merely has a login header', 'Broken Authentication', 'CWE-287', 'Critical', 'Verify the token in the header before letting the request through.', 'Needs Review');
const JOIN_BY_NAME = () => rule('PY-BROKEN-ACCESS', 'broken-access', 'Naming an existing organisation makes the caller a member', 'Broken Access Control', 'CWE-862', 'High', 'Require an invitation or the approval of an administrator.', 'Needs Review');
const CHOSEN_ROLE = () => rule('PY-BROKEN-ACCESS', 'broken-access', 'Role taken from the form of the person who joins', 'Broken Access Control', 'CWE-863', 'High', 'Use the role stored with the invitation, or a fixed one.', 'Needs Review');

/** These say outright that somebody is signed in, or as what. */
const STATUS_COOKIE = "(?:is_?)?(?:logged_?in|authenticated|admin|staff|superuser)|(?:user_?)?roles?|user_?type";
/** Harmless until they are compared with something. */
const GRANT_COOKIE = 'access|permissions?|privileges?|auth';
const NAME_COOKIE = 'user_?(?:name|id)|uid|user|account_?id';
/** The value is checked, or it only leads to a session kept here. */
const COOKIE_CHECKED = /unsign|get_signed_cookie|get_secure_cookie|\bhmac\b|signer|serializer|\bjwt\b|decrypt|\.loads\(|\bverify|\bvalidate/i;

const DECISION = /^\s*(?:if|elif|while|assert)\b/;
const REFUSAL = /\babort\s*\(|\braise\b|\breturn\b|\bredirect\s*\(|\bcontinue\b/;

/** `if` lines whose own block ends the request: a comparison that only picks a label decides nothing. */
export function refusingConditions(text: string): string[] {
  const lines = text.split('\n');
  return lines.filter((l, i) => {
    if (!DECISION.test(l)) return false;
    if (/^\s*assert\b/.test(l) || REFUSAL.test(l.slice(l.lastIndexOf(':') + 1))) return true;
    const depth = /^\s*/.exec(l)![0].length;
    // The condition may run over several lines.
    for (let j = i + 1; j < Math.min(lines.length, i + 12); j++) {
      if (!lines[j].trim() || /^\s*\)?\s*:?\s*$/.test(lines[j])) continue;
      if (/^\s*/.exec(lines[j])![0].length <= depth) return false;
      if (REFUSAL.test(lines[j])) return true;
    }
    return false;
  });
}

function cookieProof(text: string): number {
  if (!/cookies/i.test(text)) return -1;
  const jars = ['(?:self\\.)?request\\.(?:COOKIES|cookies)', ...[...text.matchAll(/\b(\w+)\s*=\s*(?:\w+\.)*SimpleCookie\(/g)].map((m) => m[1])];
  const jar = `(?:${jars.join('|')})`;
  const read = (names: string) => `${jar}(?:\\.get\\(\\s*|\\[\\s*)['"](?:${names})['"]\\s*(?:,[^)\\]]*)?[)\\]](?:\\.value)?`;
  const lines = text.split('\n');
  const held = (names: string) => [...text.matchAll(new RegExp(`\\b(\\w+)\\s*=\\s*${read(names)}`, 'gi'))].map((m) => m[1]);
  const at = (pattern: RegExp) => lines.findIndex((l) => pattern.test(l));
  if (COOKIE_CHECKED.test(text)) return -1;
  const status = [read(STATUS_COOKIE), `['"](?:${STATUS_COOKIE})['"]\\s+in\\s+${jar}`, ...held(STATUS_COOKIE).map((v) => `\\b${v}\\b`)].join('|');
  // `request.cookies.get("admin") == "true"` has its own rule.
  const direct = lines.findIndex((l) => new RegExp(`^\\s*(?:if|elif)\\b[^\\n]*(?:${status})|\\breturn\\b[^\\n]*(?:${read(STATUS_COOKIE)})\\s*==`, 'i').test(l) && !/request\.cookies(?:\.get\(|\[)\s*['"](?:is[-_]?)?admin['"][^)\]]*[)\]](?:\.lower\(\))?\s*(?:==|:)/i.test(l));
  if (direct >= 0) return direct;
  const grant = [read(GRANT_COOKIE), ...held(GRANT_COOKIE).map((v) => `\\b${v}\\b`)].join('|');
  const compared = at(new RegExp(`^\\s*(?:if|elif)\\b[^\\n]*(?:\\bin\\s+(?:${grant})|(?:${grant})\\s*==\\s*['"])`, 'i'));
  if (compared >= 0) return compared;
  // A remembered user name fills in a form; as the key of a lookup it is the sign-in.
  if (/\bsession|\btoken|passw/i.test(text)) return -1;
  const who = [read(NAME_COOKIE), ...held(NAME_COOKIE).map((v) => `\\b${v}\\b`)].join('|');
  return at(new RegExp(`(?:\\.(?:get|filter|filter_by|get_or_404|first_or_404|find_one|execute|query)|\\bget_object_or_404|\\b(?:get|load|find)_(?:user|account)\\w*)\\([^\\n]*(?:${who})`, 'i'));
}

const LOGIN_HEADER = /\b(?:HTTP_)?(?:AUTHORIZATION|(?:X[-_])?(?:ACCESS[-_]TOKEN|AUTH[-_]TOKEN|API[-_]KEY))\b/i;
/** `if 'HTTP_AUTHORIZATION' in request.META: return view(request)`, and what the header says is never read. */
function headerPresence(text: string): number {
  if (!LOGIN_HEADER.test(text) || !/\b401\b|\b403\b|unauthori[sz]ed|forbidden|PermissionDenied/i.test(text)) return -1;
  // Read, or handed to somebody who may read it.
  if (/\.(?:META|headers)\s*(?:\[|\.get\()|\bauthorization\b(?=\s*\.)|\b(?:verify|decode|validate|authenticate|check)\w*\(/.test(text)) return -1;
  return text.split('\n').findIndex((l) => /^\s*(?:if|elif)\b.*\bin\s+(?:self\.)?request\.(?:META|headers)\b/.test(l));
}

/** The password parameter of a login function that nothing in it reads. */
function ignoresPassword(fn: PyFunctionSymbol): boolean {
  if (!/^(?:login|log_in|sign_?in|authenticate(?:_user)?|(?:verify|check|validate)_(?:password|credentials|login|user))$/i.test(fn.name)) return false;
  const secret = fn.params.find((p) => /^(?:password|passwd|pwd|passphrase)$/i.test(p));
  if (!secret || fn.decorators.some((d) => /abstract|overload/.test(d.dottedName))) return false;
  let read = false;
  let succeeds = false;
  for (const statement of fn.node.body) {
    walkPyAst(statement, (n) => {
      const name = n._type === 'Name' || n._type === 'Attribute' ? getDottedName(n) || '' : '';
      // Another proof is looked at: a proxy header, a certificate, a ticket. `locals()` and `raise` say nothing.
      if (name === secret || /^locals$|NotImplemented|header|cookie|remote_user|environ|ticket|assertion|certificate|\.META$/i.test(name)) read = true;
      if (n._type === 'Return') {
        const value = (n as unknown as { value?: PyAstNode | null }).value;
        if (value && !(value._type === 'Constant' && !(value as unknown as { value: unknown }).value)) succeeds = true;
      }
      return !read;
    });
  }
  return succeeds && !read;
}

const DOMAIN = /^[a-z0-9][\w-]*(?:\.[\w-]+)*\.[a-z]{2,}$/i;
function looseDomains(fn: PyFunctionSymbol, emit: Emit): void {
  walkPyAst(fn.node, (n) => {
    if (n._type !== 'Call' || (n as PyCall).func._type !== 'Attribute') return;
    const { attr, value } = (n as PyCall).func as unknown as { attr: string; value: PyAstNode };
    if (attr !== 'endswith') return;
    const arg = (n as PyCall).args[0];
    const endings = arg?._type === 'Tuple' ? (arg as unknown as { elts: PyAstNode[] }).elts : [arg];
    const subject = (getDottedName(value) || '').replace(/\(\)/g, '').split('.').filter((p) => !/^(?:lower|strip|casefold)$/.test(p)).pop() || '';
    if (!/(?:e?mail|domain|host(?:name)?|netloc|origin)$/i.test(subject)) return;
    if (endings.some((e) => DOMAIN.test(extractConstString(e) || ''))) emit(LOOSE_DOMAIN(/mail/i.test(subject)), n.lineno || fn.line);
  });
}

const CURRENT_USER = /^_*(?:current|logged_?in|active|signed_?in|auth(?:enticated)?)_?(?:user(?:_?name|_?id)?|account|session)$/i;
/** `global current_user` filled in by a handler: whoever calls next is that user. */
function sharedLogin(fn: PyFunctionSymbol, emit: Emit): void {
  const shared = new Set<string>();
  let line = 0;
  walkPyAst(fn.node, (n) => {
    if ((n._type as string) === 'Global') for (const name of (n as unknown as { names: string[] }).names) if (CURRENT_USER.test(name)) shared.add(name);
    if (n._type !== 'Assign' || line) return;
    const a = n as unknown as PyAssign;
    // Signing out, or back to a fixed guest, names nobody.
    let named = false;
    walkPyAst(a.value, (x) => { if (x._type === 'Name') named = true; });
    if (named && a.targets.some((t) => shared.has(getDottedName(t) || ''))) line = n.lineno || fn.line;
  });
  if (line) emit(SHARED_LOGIN(), line);
}

const OWN_SECRET = /(?:^|_)(?:(?:api|secret|private|signing|encryption|decrypt(?:ion)?|master|service|jwt|aes)_?key|secret|password|passwd|bearer|(?:access|auth|api|admin|internal|master|service|bearer)_?token|credentials?)$/i;
/** Made to be shown: a page needs them in the browser. */
const PUBLIC_KEY = /public|publishable|client|site|maps|vapid|csrf|recaptcha|turnstile|hash|header|field|name|label|prompt|placeholder|error|message|_re$/i;

/** Module-level names that hold a key, a password or a table of them. */
function ownSecrets(mod: PyModuleInfo): Set<string> {
  const names = new Set<string>();
  for (const [name, { value }] of mod.topLevelAssigns) {
    if (!OWN_SECRET.test(name) || PUBLIC_KEY.test(name)) continue;
    const fromEnv = value._type === 'Call' && /^os\.(?:getenv|environ\.get)$/.test(resolve(mod, getDottedName((value as PyCall).func) || '')) ||
      value._type === 'Subscript' && resolve(mod, getDottedName((value as unknown as { value: PyAstNode }).value) || '') === 'os.environ';
    const text = extractConstString(value);
    const table = value._type === 'Dict' && (value as PyDict).values.some((v) => extractConstString(v));
    if (fromEnv || table || (text && text.length > 5 && !/\s/.test(text))) names.add(name);
  }
  return names;
}

/** The first line of `fn` that puts a secret of the module into what is returned, following helpers of the same module. */
function returnsSecret(mod: PyModuleInfo, fn: PyFunctionSymbol, secrets: Set<string>, depth = 0): number {
  const tainted = new Set(secrets);
  let line = 0;
  const holds = (node: PyAstNode | null | undefined): number => {
    if (!node) return 0;
    const part = node as unknown as Record<string, PyAstNode & PyAstNode[]>;
    const any = (nodes: (PyAstNode | null | undefined)[]) => nodes.map(holds).find(Boolean) ?? 0;
    switch (node._type) {
      case 'Name': return tainted.has(getDottedName(node)!) ? node.lineno || fn.line : 0;
      // `app.config["SECRET_KEY"]`, `settings.SECRET_KEY`
      case 'Attribute': return /^(?:settings|config|cfg)\.\w+$/i.test(getDottedName(node) || '') && OWN_SECRET.test(getDottedName(node)!) && !PUBLIC_KEY.test(getDottedName(node)!.split('.')[1]) ? node.lineno || fn.line : 0;
      case 'Subscript': {
        const key = extractConstString(part.slice);
        if (part.slice._type === 'Slice') return 0;
        if (/(?:^|\.)config$/.test(getDottedName(part.value) || '') && key && OWN_SECRET.test(key) && !PUBLIC_KEY.test(key)) return node.lineno || fn.line;
        // One entry of a table counts when its name says it is secret.
        return key !== null && !OWN_SECRET.test(key) ? 0 : holds(part.value);
      }
      case 'JoinedStr': case 'Dict': return any(part.values);
      case 'FormattedValue': case 'Await': case 'Starred': return holds(part.value);
      case 'BinOp': return any([part.left, part.right]);
      case 'IfExp': return any([part.body, part.orelse]);
      case 'Tuple': case 'List': return any(part.elts);
      case 'Call': {
        const call = node as PyCall;
        const name = getDottedName(call.func) || '';
        const short = call.func._type === 'Attribute' ? (call.func as unknown as { attr: string }).attr : name;
        if (/^(?:str|dict|list|jsonify|dumps|JSONResponse|Response|HttpResponse|JsonResponse|make_response|PlainTextResponse|format|join|encode|copy)$/.test(short)) {
          const receiver = call.func._type === 'Attribute' ? (call.func as unknown as { value: PyAstNode }).value : null;
          // `text.encode()` passes the text on; `jwt.encode(claims, KEY)` signs with the key and keeps it.
          return short === 'encode' ? holds(receiver) : any([receiver, ...call.args, ...call.keywords.map((k) => k.value)]);
        }
        const helper = call.func._type === 'Name' ? mod.functions.get(name) : undefined;
        return helper && helper !== fn && depth < 2 && returnsSecret(mod, helper, secrets, depth + 1) ? node.lineno || fn.line : 0;
      }
      default: return 0;
    }
  };
  walkPyAst(fn.node, (n) => {
    if (line || (n !== fn.node && /FunctionDef$/.test(n._type))) return false;
    if (n._type === 'Assign' || n._type === 'AugAssign') {
      const a = n as unknown as { targets?: PyAstNode[]; target?: PyAstNode; value: PyAstNode };
      const found = holds(a.value);
      for (const name of (a.targets ?? [a.target!]).flatMap(extractTargetIdentifiers)) {
        if (found) tainted.add(name); else if (n._type === 'Assign' && !name.includes('[') && !secrets.has(name)) tainted.delete(name);
      }
    } else if (n._type === 'For') {
      const loop = n as unknown as { iter: PyCall; target: PyAstNode };
      const table = loop.iter._type === 'Call' && /\.(?:items|values)$/.test(getDottedName(loop.iter.func) || '') ? (loop.iter.func as unknown as { value: PyAstNode }).value : null;
      if (table && holds(table)) for (const name of extractTargetIdentifiers(loop.target)) tainted.add(name);
    } else if (n._type === 'Call' && /^\w+\.(?:append|write)$/.test(getDottedName((n as PyCall).func) || '')) {
      if ((n as PyCall).args.some(holds)) tainted.add(getDottedName((n as PyCall).func)!.split('.')[0]);
    } else if (n._type === 'Return') line = holds((n as unknown as { value?: PyAstNode }).value);
    return;
  });
  return line;
}

const PLAIN_BASE = /^(?:\w+\.)*(?:View|(?:Generic)?(?:Create|Update|Delete|Detail|List|Form|Template)View|LoginRequiredMixin|SuccessMessageMixin|PermissionRequiredMixin|object)$/;
/** `test_func` is only called by UserPassesTestMixin; and an edit view of owned records needs an owner check at all. */
function djangoViews(graph: PythonProjectGraph, mods: PyModuleInfo[], emitIn: (mod: PyModuleInfo) => Emit): void {
  const all = mods.flatMap((m) => [...m.classes.values()].map((cls) => ({ m, cls })));
  /** null: a base class nobody can look into. */
  const ancestry = (m: PyModuleInfo, cls: PyClassSymbol, depth = 0): PyClassSymbol[] | null => {
    const out = [cls];
    for (const base of cls.bases) {
      if (PLAIN_BASE.test(base)) continue;
      const parent = depth < 5 ? resolvePythonCallable(graph, m.file, base).cls : undefined;
      const above = parent && parent !== cls ? ancestry(graph.modules.get(parent.file) ?? m, parent, depth + 1) : null;
      if (!above) return null;
      out.push(...above);
    }
    return out;
  };
  for (const { m, cls } of all) {
    if (!cls.bases.some((b) => /View$/.test(b))) continue;
    const line = ancestry(m, cls);
    if (!line || all.some((x) => x.cls !== cls && x.cls.bases.includes(cls.name))) continue;
    const has = (method: string) => line.some((c) => c.methods.has(method));
    if (has('test_func')) { emitIn(m)(DEAD_TEST(), cls.line); continue; }
    if (!line.some((c) => c.bases.some((b) => /(?:^|\.)(?:Update|Delete)View$/.test(b)))) continue;
    if (['get_queryset', 'get_object', 'dispatch', 'has_permission', 'setup'].some(has) || line.some((c) => c.classAttributes.has('permission_required') || c.decorators.length > 0)) continue;
    // `post`, `delete` or `form_valid` that compares the owner and refuses.
    const own = line.flatMap((c) => [...c.methods.values()]).map((f) => codeLines(graph.modules.get(f.file)!.parsed).slice(f.line - 1, f.endLine).join('\n')).join('\n');
    if (refusingConditions(own).some((c) => /request\.user/.test(c)) || /PermissionDenied|\babort\(/.test(own)) continue;
    const model = getDottedName(cls.classAttributes.get('model'));
    const record = model ? resolvePythonCallable(graph, m.file, model).cls : undefined;
    // The record names one user as its owner.
    let owned = false;
    walkPyAst(record?.node, (n) => {
      if (n._type !== 'Assign' || !/^(?:owner|author|user|creator|created_by|customer|posted_by)$/.test(getDottedName((n as unknown as PyAssign).targets[0]) || '')) return;
      const field = (n as unknown as PyAssign).value as PyCall;
      const target = field.args?.[0];
      if (/ForeignKey$|OneToOneField$/.test(getDottedName(field.func) || '') && /(?:^|\.)User$|AUTH_USER_MODEL$|^get_user_model\(\)$/.test(getDottedName(target) || extractConstString(target) || '')) owned = true;
    });
    const wrapped = new RegExp(`(?:permission_required|user_passes_test|staff\\w*|admin\\w*|superuser\\w*|owner\\w*)\\b[^\\n]*\\b${cls.name}\\.as_view`);
    if (owned && !mods.some((x) => wrapped.test(x.parsed.content))) emitIn(m)(UNOWNED_VIEW(), cls.line);
  }
}

const OWNER_FIELD = /(?:owner|user|author|creator|created_by|customer|tenant|org)(?:_?\w*?id)?\b/i;
const CALLER = /\bsession\b|current_?user|request\.user|\bg\.user|\buser\.id\b|\buser_?id\b/i;

/** `first = load(ids[0])`, an owner check on `first`, then a statement over all of `ids`. */
function firstOnly(text: string): number {
  for (const m of text.matchAll(/\b(\w+)\s*=\s*[^\n]*\b(\w+)\[0\][^\n]*/g)) {
    const [, first, list] = m;
    if (!new RegExp(`\\b${list}\\s*=\\s*[^\\n]*(?:request\\.|payload|data|body|\\bfor\\b)`).test(text)) continue;
    const rest = text.slice(m.index! + m[0].length);
    const checks = refusingConditions(rest);
    if (!checks.some((c) => new RegExp(`\\b${first}\\b`).test(c) && OWNER_FIELD.test(c) && /[!=]=/.test(c) && CALLER.test(c))) continue;
    if (checks.some((c) => !new RegExp(`\\b${first}\\b`).test(c) && (CALLER.test(c) || /\ball\(|\bany\(/.test(c)))) continue;
    const write = new RegExp(`\\b(?:UPDATE\\s+[\\w"{}.]+\\s+SET|DELETE\\s+FROM)\\b[^\\n]*\\bIN\\b[^\\n]*\\b${list}\\b|(?:id|pk)__?in\\s*=\\s*${list}\\b[^\\n]*\\.(?:update|delete)\\(|\\.in_\\(\\s*${list}\\b[^\\n]*\\.(?:update|delete)\\(`, 'i').exec(rest);
    if (write && !/\bAND\s+\w*(?:owner|user|org|tenant)\w*\s*=/i.test(write[0])) return m.index! + m[0].length + write.index;
  }
  return -1;
}

const FORM = /\brequest\.(?:form|POST|json|data|values|get_json\(\)|args)\b|\b(?:payload|body|data)(?:\.get\(|\[)/;

/** A new password for the account named in the request, and nothing that only its owner has. */
function openReset(about: string, text: string): number {
  if (!/reset|recover|forg[eo]t/i.test(about) || !FORM.test(text)) return -1;
  // What a message says about a code is not a check of one.
  text = text.replace(/\bflash\([^\n]*/g, (s) => ' '.repeat(s.length));
  // The caller's own identity: a session of a signed-in user, or their old password.
  if (/\bsession\W+(?:get\W+)?\w*(?:user|uid|email|account|reset|otp|verified)|current_?user|request\.user\b|(?:old|current)_?pass/i.test(text)) return -1;
  if (/token|\bcode\b|_code|\botp\b|\bpin\b|signature|check_password|verify|\bsecret|answer|\buidb?64|\bsign/i.test(text)) return -1;
  const write = /\bUPDATE\s+\w+\s+SET\s+[^\n]*passw|\.set_password\(|\.(?:password|password_hash|hashed_password)\s*=(?!=)|\[['"]password(?:_hash)?['"]\]\s*=(?!=)/i.exec(text);
  return write ? write.index : -1;
}

const GROUP = '(?:org|organi[sz]ation|tenant|compan(?:y|ie)|team|workspace)s?';
/** `SELECT id FROM orgs WHERE name = ?` with a name the visitor typed, then a membership row. */
function joinsByName(about: string, text: string): number {
  if (!/regist|sign_?up|join|enrol/i.test(about) || /invit|(?:access|join)_?(?:token|code)|approv|pending|\bdomain|verif/i.test(text)) return -1;
  const found = new RegExp(`\\bFROM\\s+${GROUP}\\s+WHERE\\s+(?:name|slug|title)\\b|\\b(?:Org\\w*|Tenant|Company|Team|Workspace)\\.(?:query|objects)\\.\\w+\\(\\s*(?:name|slug)(?:__iexact)?\\s*=`, 'i').exec(text);
  if (!found || !FORM.test(text)) return -1;
  const join = new RegExp(`INSERT\\s+INTO\\s+\\w*(?:member|${GROUP}_users)\\w*|\\b(?:Org\\w*)?Member(?:ship)?(?:\\.objects\\.create)?\\(|\\.members\\.(?:add|append)\\(`, 'i').exec(text.slice(found.index));
  return join ? found.index + join.index : -1;
}

/** Whoever joins or registers sends the role along, and the list it is checked against includes the highest one. */
function choosesRole(about: string, text: string): number {
  if (!/accept|join|enrol|regist|sign_?up|redeem/i.test(about)) return -1;
  for (const m of text.matchAll(/\b(\w*role)\s*=\s*\(?\s*(?:request\.\w+|payload|data|body)(?:\.get\(|\[)\s*['"]\w*role['"][^\n]*/g)) {
    const rest = text.slice(m.index! + m[0].length);
    const list = new RegExp(`\\b${m[1]}\\s+(?:not\\s+)?in\\s*([{(\\[][^\\n]*?[})\\]])`).exec(rest);
    // Without any list the older rule for role fields speaks.
    if (list && /['"](?:owner|admin(?:istrator)?|superuser)['"]/i.test(list[1]) && /\bINSERT\s+INTO\b|\.objects\.create\(|\.add\(|\brole\s*=/i.test(rest)) return m.index!;
  }
  return -1;
}

/** A function without its comments and docstrings, line for line. */
const codeOf = (mod: PyModuleInfo, fn: PyFunctionSymbol) => codeLines(mod.parsed).slice(fn.line - 1, fn.endLine).join('\n').replace(/("""|''')[\s\S]*?\1/g, (s) => s.replace(/[^\n]/g, '')).replace(/(^|\s)#[^\n]*/g, '$1');

export function checkCallerClaims(graph: PythonProjectGraph, mods: PyModuleInfo[], emitIn: (mod: PyModuleInfo) => Emit): void {
  const handlers = new Map(graph.routes.filter((r) => r.handlerFunction).map((r) => [r.handlerFunction!, r]));
  const network = servesMcpOverNetwork(graph);
  const everything = mods.map((m) => m.parsed.content).join('\n');
  const races = graph.routes.length > 0 && !serialised(everything);
  // A helper that takes the lock, or loads the row with one.
  const lockers = races ? mods.flatMap((m) => m.allFunctions.filter((f) => LOCKED.test(codeLines(m.parsed).slice(f.line - 1, f.endLine).join('\n'))).map((f) => f.name)) : [];
  const locks = lockers.length ? new RegExp(`\\b(?:${lockers.join('|')})\\s*\\(`) : null;
  const constrained = neverNegative(everything);
  for (const mod of mods) {
    const emit = emitIn(mod);
    const secrets = ownSecrets(mod);
    const whole = codeLines(mod.parsed).join('\n');
    checkSeeds(whole, (r, index) => { if (index >= 0) emit(r, whole.slice(0, index).split('\n').length); });
    for (const fn of mod.allFunctions) {
      const text = codeOf(mod, fn);
      const report = (r: ReturnType<typeof rule>, index: number) => { if (index >= 0) emit(r, fn.line + text.slice(0, index).split('\n').length - 1); };
      const route = handlers.get(fn);
      const tool = isMcpEntry(mod, fn);
      // An outer function would repeat what its wrapper does.
      const nested = mod.allFunctions.some((f) => f !== fn && f.line > fn.line && f.endLine <= fn.endLine);
      const cookie = nested ? -1 : cookieProof(text);
      if (cookie >= 0) emit(COOKIE_PROOF(), fn.line + cookie);
      if (!/(?:^|\/)examples?\//.test(mod.file.replace(/\\/g, '/')) && ignoresPassword(fn)) emit(PASSWORD_IGNORED(), fn.line);
      const present = nested ? -1 : headerPresence(text);
      if (present >= 0) emit(HEADER_PRESENT(), fn.line + present);
      if (!nested) checkTokenTrust(fn.name, text, report);
      if (!nested && races && !locks?.test(text.slice(text.indexOf('\n') + 1)) && !fn.decorators.some((d) => /lock|serial|mutex/i.test(d.rawName)) && !/(?:^|\/)(?:commands|scripts?|migrations?|seeds?|fixtures|examples?)\/|(?:seed|populate|fixture)\w*\.py$/i.test(mod.file.replace(/\\/g, '/'))) checkMoney(text, constrained, report);
      looseDomains(fn, emit);
      if (!route && !tool) continue;
      if (route || network) sharedLogin(fn, emit);
      // Handing out a token after the password was compared is what a login does.
      const signsIn = /log_?in|sign_?in|auth/i.test(fn.name) && /passw\w*['"\])]*\s*[!=]=|[!=]=\s*\w*passw|check_password|compare_digest|verify/i.test(text);
      const line = signsIn ? 0 : returnsSecret(mod, fn, secrets);
      if (line) emit(SECRET_OUT(), line);
      if (!route) continue;
      const about = `${route.path} ${fn.name}`;
      checkSignInRoute(route.path, fn.params, text, report, fn.decorators.map((d) => d.rawName).join(' '));
      report(FIRST_ONLY(), firstOnly(text));
      report(OPEN_RESET(), openReset(about, text));
      report(JOIN_BY_NAME(), joinsByName(about, text));
      report(CHOSEN_ROLE(), choosesRole(about, text));
    }
  }
  djangoViews(graph, mods, emitIn);
  checkSignInState(graph, mods, codeOf, emitIn);
  checkTenantScope(graph, mods, codeOf, emitIn);
}
