/** Django records that belong to an organisation or a user: looked up through the caller in one place and by the bare id in another. */
import { codeLines, getDottedName, type PyCall } from './pythonAstParser';
import { refusingConditions } from './pythonCallerClaims';
import type { PyClassSymbol, PyFunctionSymbol, PyModuleInfo, PythonProjectGraph } from './pythonModuleGraph';
import { joined } from './pythonMoneyRules';
import { rule, type Emit } from './pythonStructuralAnalyzer';

const GLOBAL_LOOKUP = () => rule('PY-IDOR-BOLA', 'idor-bola', 'Record looked up among those of every organisation', 'Broken Object Level Authorization', 'CWE-639', 'High', 'Look the id up in the queryset that is limited to the caller, as elsewhere in this project.', 'Needs Review');
const GLOBAL_LIST = () => rule('PY-IDOR-BOLA', 'idor-bola', 'List of the records of every organisation', 'Broken Object Level Authorization', 'CWE-639', 'High', 'Filter get_queryset() by the organisations of request.user, as the neighbouring views do.', 'Needs Review');
const PRIVATE_NOTES = () => rule('PY-INFO-EXPOSURE', 'private-records', 'Entries marked as private included in an anonymous reply', 'Information Exposure', 'CWE-200', 'High', 'Leave out the entries whose private flag is set.', 'Needs Review');
const ANONYMOUS_SENDER = () => rule('PY-BROKEN-ACCESS', 'broken-access', 'Record written in the name of a user who may not be signed in', 'Broken Authentication', 'CWE-306', 'High', 'Add @login_required, as the other views have.', 'Needs Review');

const GROUP = '(?:org|organi[sz]ation|tenant|company|team|workspace)';
const CALLER = `(?:request\\.user|current_user|\\buser\\b|\\b\\w*_for_user\\()`;
/** Who somebody is and where they belong is what the scoping itself is made of. */
const PEOPLE = /user|member|profile|account|role|permission|session|token|invit/i;
const SCOPING = new RegExp(`\\.(?:filter|get)\\([^\\n]*(?:${CALLER}|\\b(?:\\w+__)?(?:${GROUP}|owner)(?:_id|_pk)?(?:__in|__\\w+)?\\s*=)`, 'i');
const BY_ID = '(?:pk|id|uuid|uid|slug|ref|public_id)';
const STAFF = /staff|admin|superuser|permission_?required|user_?passes_?test|IsAdminUser|has_perm/i;
const PLAIN = /^(?:IsAuthenticated|AllowAny|IsAuthenticatedOrReadOnly)$/;

interface Part { mod: PyModuleInfo; fn: PyFunctionSymbol; cls?: PyClassSymbol; raw: string; text: string }

const views = (cls: PyClassSymbol | undefined) => !!cls?.bases.some((b) => /(?:View|ViewSet)$/.test(b));
/** The guards of a view as text; a permission class of the project's own may ask for the owner. */
function guards(p: Part): string {
  const lines = codeLines(p.mod.parsed);
  const own = p.fn.decorators.map((d) => lines.slice(d.line - 1, p.fn.line - 1).join('\n')).join('\n');
  const list = p.cls?.classAttributes.get('permission_classes');
  return `${own}\n${p.cls?.bases.join(' ') ?? ''}\n${list ? lines.slice((list.lineno ?? 1) - 1, (list.lineno ?? 1) + 3).join('\n').split(']')[0] : ''}`;
}
const customPermission = (text: string) => [...text.matchAll(/permission_classes\W*[([]*([^\])\n]*)/g)].some((m) => m[1].split(/[\s,]+/).some((n) => /^\w+$/.test(n) && !PLAIN.test(n)));

/** Names in `text` that carry what the client sent. */
function sentNames(p: Part): Set<string> {
  const known = new Set([...p.fn.params.filter((n) => !/^(?:self|request|args|user)$/.test(n)), 'kwargs']);
  for (let pass = 0; pass < 2; pass++) for (const m of p.text.matchAll(/^[ \t]*(?:(\w+)\s*=(?!=)|for\s+(\w+)\s+in\b)([^\n]*)$/gm)) {
    if (/\brequest\.(?:data|GET|POST|query_params|resolver_match)|self\.kwargs/.test(m[3]) || [...known].some((n) => new RegExp(`(?<![\\w.])${n}\\b(?!\\.\\w*id\\b)`).test(m[3]))) known.add(m[1] ?? m[2]);
  }
  return known;
}

/** `get_object_or_404(Ticket, uuid=ref)` where other views use `tickets_of(user)`. */
function globalLookup(p: Part, scoped: Set<string>, refuses: ReadonlySet<string>, signedIn: boolean): number {
  const guarded = guards(p);
  // Where other views ask for a sign-in and this one does not, the record is served to anybody on purpose.
  if (signedIn && p.cls && !p.cls.classAttributes.has('permission_classes') && !/Login|Authenticated|ViewSet|API|Generic/i.test(guarded) && !/request\.user/.test(p.text)) return -1;
  if (STAFF.test(guarded) || customPermission(guarded) || /check_object_permissions|has_object_permission|PermissionDenied/.test(p.text)) return -1;
  const sent = sentNames(p);
  for (const m of p.text.matchAll(new RegExp(`(?:(\\w+)\\s*=(?!=)\\s*)?(?:get_object_or_404\\(\\s*([A-Z]\\w*)\\b|([A-Z]\\w*)\\.objects\\b)([^\\n]*)`, 'g'))) {
    const model = m[2] ?? m[3];
    const rest = m[4];
    if (!scoped.has(model) || new RegExp(`${CALLER}|\\b${GROUP}`, 'i').test(rest.replace(/\.(?:select_related|prefetch_related|only|defer)\([^()]*\)/g, ''))) continue;
    // `is_public=True`, and `filter(inventory__in=self.get_accessible_inventories())`
    if (/\b(?:is_)?(?:public|published|shared)\s*=\s*True|\w*(?:accessible|visible|permitted|allowed)_?\w*\(/.test(rest)) continue;
    const id = new RegExp(`\\b${BY_ID}\\s*=\\s*(?:(?:int|str|UUID)\\(\\s*)?((?:self\\.)?\\w+)(\\.\\w+)?`).exec(rest);
    if (!id || (m[3] && !/\.(?:get|filter)\(/.test(rest))) continue;
    if (!(sent.has(id[1]) || id[1] === 'self.kwargs' || (id[1] === 'request' && /^\.(?:data|GET|POST|query_params)$/.test(id[2] ?? '')))) continue;
    // What was found is compared with the caller, or handed on together with the caller.
    // Narrowed to a parent record that was looked up among the caller's own.
    const parent = [...rest.matchAll(/\b\w+(?:__|_)(?:pk|id|uuid)\s*=\s*(\w+)/g)].map((x) => x[1]);
    if (parent.length && refusingConditions(p.text.slice(0, m.index)).some((c) => /request\.user|accessible|visible|permitted|allowed/.test(c) && parent.some((x) => new RegExp(`\\b${x}\\b`).test(c)))) continue;
    const after = p.text.slice(m.index);
    const row = m[1] && new RegExp(`\\b${m[1]}\\b`);
    // `is_owner = row.owner == request.user`, tested further down
    const compared = row ? [...after.matchAll(/^[ \t]*(\w+)\s*=(?!=)([^\n]*)$/gm)].filter((x) => row.test(x[2]) && /request\.user/.test(x[2]) && /[!=]=|\bin\b/.test(x[2])).map((x) => x[1]) : [];
    // `bookmark_read(request, asset.bookmark_id)`: a function of the project that refuses other people's records
    if (row && [...after.matchAll(/\b(\w+)\(([^\n]*)/g)].some((x) => refuses.has(x[1]) && row.test(x[2]) && /\brequest\b|\buser\b/.test(x[2]))) continue;
    if (refusingConditions(after).some((c) => (/request\.user|current_user|\bcan_|allowed|permitted/.test(c) && (!row || row.test(c))) || compared.some((v) => new RegExp(`\\b${v}\\b`).test(c))) || (row && after.split('\n').some((l) => row.test(l) && /\w*(?:check|can|require|ensure|verify|assert|authori[sz]e|visible)\w*\([^\n]*(?:request|user)/i.test(l)))) continue;
    return m.index;
  }
  return -1;
}

export function checkTenantScope(graph: PythonProjectGraph, mods: PyModuleInfo[], textOf: (mod: PyModuleInfo, fn: PyFunctionSymbol) => string, emitIn: (mod: PyModuleInfo) => Emit): void {
  const django = mods.filter((m) => /^\s*(?:from|import)\s+(?:django|rest_framework)\b/m.test(m.parsed.content));
  if (!django.length) return;
  const parts: Part[] = django.flatMap((mod) => mod.allFunctions.map((fn) => {
    const raw = textOf(mod, fn);
    return { mod, fn, cls: fn.className ? mod.classes.get(fn.className) : undefined, raw, text: joined(raw) };
  }));
  const report = (p: Part, r: ReturnType<typeof rule>, index: number) => { if (index >= 0) emitIn(p.mod)(r, p.fn.line + p.raw.slice(0, index).split('\n').length - 1); };
  const models = new Map(django.flatMap((m) => [...m.classes.values()]).map((c) => [c.name, c]));
  /** The model belongs to an organisation. */
  const grouped = (name: string) => [...(models.get(name)?.classAttributes ?? [])].some(([field, value]) => new RegExp(`^${GROUP}$`, 'i').test(field) && value._type === 'Call' && /ForeignKey$/.test(getDottedName((value as PyCall).func) || ''));

  const scoped = new Set(parts.flatMap((p) => [...p.text.matchAll(/\b([A-Z]\w*)\.objects\b([^\n]*)/g)].filter((m) => SCOPING.test(m[2]) && (p.fn.name === 'get_queryset' || /_(?:for|of)_|user/i.test(p.fn.name) || new RegExp(CALLER).test(m[2]))).map((m) => m[1])).filter((n) => !PEOPLE.test(n)));
  const handlers = parts.filter((p) => p.fn.params.includes('request') || views(p.cls));
  const refuses = new Set(parts.filter((p) => /\braise\b|PermissionDenied/.test(p.text) && /request\.user|\buser\b/.test(p.text) && /[!=]=|\bin\b/.test(p.text)).map((p) => p.fn.name));
  const signedIn = django.some((m) => /@login_required|LoginRequiredMixin/.test(m.parsed.content));
  for (const p of handlers) if (p.fn.name !== 'get_queryset') report(p, GLOBAL_LOOKUP(), globalLookup(p, scoped, refuses, signedIn));

  const lists = parts.filter((p) => p.fn.name === 'get_queryset' && views(p.cls));
  const limited = lists.filter((p) => /self\.request\.user|\buser\b/.test(p.text));
  for (const p of lists) {
    const all = /\breturn\s+([A-Z]\w*)\.objects\b([^\n]*)/.exec(p.text);
    if (!all || limited.length < 2 || limited.includes(p) || p.text.split(/\breturn\b/).length > 2 || !grouped(all[1]) || /\.(?:filter|exclude|none|get)\(/.test(all[2]) || /\bif\b/.test(p.text)) continue;
    const guarded = guards(p);
    if (!STAFF.test(guarded) && !customPermission(guarded)) report(p, GLOBAL_LIST(), all.index);
  }

  for (const p of handlers) {
    if (!/AllowAny/.test(guards(p))) continue;
    const told = /['"](?:is_)?(?:private|internal)['"]\s*:\s*(\w+)\.(?:is_)?(?:private|internal)\b/.exec(p.text);
    const loop = told && new RegExp(`\\bfor\\s+${told[1]}\\s+in\\s+[^\\n]*?\\.all\\(\\)([^\\n]*)`).exec(p.text);
    if (loop && !/\bif\b/.test(loop[1]) && !/if\s+(?:not\s+)?\w+\.(?:is_)?(?:private|internal)/.test(p.text)) report(p, PRIVATE_NOTES(), loop.index);
  }

  const code = mods.map((m) => m.parsed.content).join('\n');
  const guardedView = /@login_required|LoginRequiredMixin/;
  if (!guardedView.test(code.replace(/^\s*#.*$/gm, '')) || /LoginRequiredMiddleware/.test(code)) return;
  for (const p of parts) {
    if (p.fn.params[0] !== 'request' || p.cls || /user|login|auth|permission|staff|admin/i.test(p.fn.decorators.map((d) => d.rawName).join(' ')) || /is_authenticated|is_anonymous|\bauthenticate\(/.test(p.text)) continue;
    if (new RegExp(`\\w*(?:required|protect\\w*|staff\\w*)\\([^\\n]*\\b${p.fn.name}\\b`).test(code)) continue;
    // `sender=request.user` fails for a visitor; the name of the anonymous user is an empty string and does not.
    const write = /(?:\bINSERT\s+INTO\b|\.objects\.create\(|\b[A-Z]\w+\()[^\n]*\brequest\.user\.(?:username|email|get_username\(\))/i.exec(p.text);
    if (write && (/INSERT|create\(/i.test(write[0]) || /\.save\(/.test(p.text))) emitIn(p.mod)(ANONYMOUS_SENDER(), p.fn.line);
  }
}
