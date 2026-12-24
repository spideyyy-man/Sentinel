/** Stored rows, model fields and JSONP callback names that Python code formats into HTML by hand. */
import { extractConstString, extractTargetIdentifiers, getDottedName, isPyNode, walkPyAst, type PyAstNode, type PyCall } from './pythonAstParser';
import type { PyFunctionSymbol, PyModuleInfo } from './pythonModuleGraph';
import { rule, type Emit } from './pythonStructuralAnalyzer';

const xss = (title: string) => rule('PY-XSS', 'xss', title, 'Cross-Site Scripting (XSS)', 'CWE-79', 'High',
  'Encode each value with html.escape() or markupsafe.escape(), or render the page with an auto-escaping template.', 'Needs Review');

const WEB = /^\s*(?:from|import)\s[^\n]*\b(?:flask|django|fastapi|starlette|tornado|aiohttp|bottle|quart|sanic|http\.server|BaseHTTPServer)\b/m;
const TAG = /<\/?(?:html|head|title|body|div|span|p|pre|b|i|em|strong|h[1-6]|script|a|img|table|tr|th|td|ul|ol|li|form|input|textarea|option|label)\b[^>]*>/i;
/** Columns the server fills in itself. */
const SERVER_COLUMN = /^(?:id|pk|uuid|count|total|price|amount|quantity|qty|date|time|timestamp|role|status|\w+_(?:id|at|count|date|hash)|is_\w+)$/i;
const ROWS = /\.(?:fetchall|fetchone|fetchmany)\(/;
/** Methods that hand their text on; any other call may have cleaned it. */
const KEEPS_TEXT = /^(?:str|join|format|strip|lstrip|rstrip|lower|upper|title|replace|decode|get|dict|list|tuple|enumerate|zip|reversed|sorted|items|values)$/;

type Node = PyAstNode & Record<string, unknown>;
const nodes = (v: unknown) => (Array.isArray(v) ? v.filter(isPyNode) : isPyNode(v) ? [v] : []) as Node[];
const lastName = (n: PyAstNode) => (n._type === 'Attribute' ? String((n as unknown as { attr: string }).attr) : (getDottedName(n) ?? '').split('.').pop()!);

/** `'<td>{}</td>'.format(x)`, `'<td>%s</td>' % x`, `f'<td>{x}</td>'` and `'<td>' + x`: the values put between the tags. */
function htmlValues(n: Node): Node[] | null {
  const literal = (v: unknown) => TAG.test(extractConstString(v as PyAstNode) ?? '');
  if (n._type === 'Call' && (n.func as Node)._type === 'Attribute' && (n.func as Node).attr === 'format' && literal((n.func as Node).value)) {
    return [...nodes(n.args), ...nodes((n.keywords as { value: PyAstNode }[]).map((k) => k.value))];
  }
  if (n._type === 'BinOp' && n.op === 'Mod' && literal(n.left)) return (n.right as Node)._type === 'Tuple' ? nodes((n.right as Node).elts) : nodes(n.right);
  if (n._type === 'JoinedStr') {
    const parts = nodes(n.values);
    return TAG.test(parts.map((v) => extractConstString(v) ?? ' ').join('')) ? parts.filter((v) => v._type === 'FormattedValue').flatMap((v) => nodes(v.value)) : null;
  }
  if (n._type === 'BinOp' && n.op === 'Add') {
    const parts: Node[] = [];
    const flatten = (v: Node): void => { if (v._type === 'BinOp' && v.op === 'Add') { flatten(v.left as Node); flatten(v.right as Node); } else parts.push(v); };
    flatten(n);
    return parts.some(literal) ? parts.filter((v) => v._type !== 'Constant') : null;
  }
  return null;
}

function storedMarkup(mod: PyModuleInfo, fn: PyFunctionSymbol, emit: Emit): void {
  const body = mod.parsed.lines.slice(fn.line - 1, fn.endLine).join('\n');
  const handler = fn.params.find((p) => p === 'handler');
  if (!TAG.test(body) || !(ROWS.test(body) || (handler && body.includes(`${handler}.params`)))) return;
  const raw = new Set<string>();
  const clean = new Set<string>();
  /** Names bound by a comprehension, with the list each one walks. */
  const scoped = new Map<PyAstNode, Node>();
  walkPyAst(fn.node, (n) => {
    const node = n as Node;
    const generators = (Array.isArray(node.generators) ? node.generators : []) as { target: PyAstNode; iter: Node; ifs: Node[] }[];
    generators.forEach((g, i) => {
      const names = extractTargetIdentifiers(g.target);
      for (const part of [...nodes(node.elt), ...nodes(node.key), ...nodes(node.value), ...generators.slice(i + 1).map((later) => later.iter)]) {
        walkPyAst(part, (v) => { if (v._type === 'Name' && names.includes(String((v as Node).id))) scoped.set(v, g.iter); });
      }
    });
  });

  /** A local helper that returns its argument untouched on some path. */
  const returnsRaw = (call: Node): boolean => {
    const target = mod.allFunctions.find((f) => f.name === getDottedName(call.func as PyAstNode));
    const param = target?.params[0];
    let found = false;
    const branch = (n: Node | undefined): boolean => !!n && ((n._type === 'Name' && n.id === param) || (n._type === 'IfExp' && (branch(n.body as Node) || branch(n.orelse as Node))));
    if (target) walkPyAst(target.node, (n) => { if (n._type === 'Return' && branch((n as Node).value as Node)) found = true; });
    return found;
  };
  /** Does this expression still hold text a user typed? */
  const carries = (n: Node | undefined): boolean => {
    if (!n || htmlValues(n)) return false;
    switch (n._type) {
      case 'Name': if (scoped.has(n)) return carries(scoped.get(n)!);
        return !SERVER_COLUMN.test(String(n.id)) && raw.has(String(n.id)) && !clean.has(String(n.id));
      case 'Attribute': return (handler !== undefined && getDottedName(n) === `${handler}.params`) || (!SERVER_COLUMN.test(String(n.attr)) && carries(n.value as Node));
      case 'Subscript': return !SERVER_COLUMN.test(extractConstString(n.slice as PyAstNode) ?? '') && carries(n.value as Node);
      case 'IfExp': return carries(n.body as Node) || carries(n.orelse as Node);
      case 'BoolOp': case 'Tuple': case 'List': return nodes(n.values ?? n.elts).some(carries);
      case 'BinOp': return n.op !== 'Mult' && (carries(n.left as Node) || carries(n.right as Node));
      case 'JoinedStr': return nodes(n.values).some((v) => carries(v.value as Node));
      case 'ListComp': case 'GeneratorExp': return carries(n.elt as Node);
      case 'Call': {
        const func = n.func as Node;
        const name = lastName(func);
        if (/^fetch(?:all|one|many)$/.test(name)) return true;
        if (KEEPS_TEXT.test(name)) return nodes(n.args).some(carries) || (func._type === 'Attribute' && carries(func.value as Node));
        return nodes(n.args).some(carries) && returnsRaw(n);
      }
      default: return false;
    }
  };
  const bind = (target: PyAstNode, value: Node) => {
    const names = extractTargetIdentifiers(target);
    if (carries(value)) names.forEach((x) => raw.add(x));
    // One cleaned assignment is taken as the author's intent for that name.
    else if (value._type === 'Call' && /escape|clean|sanitiz|quote|^int$|^float$/i.test(lastName(value.func as Node))) names.forEach((x) => clean.add(x));
  };
  for (let size = -1; size !== raw.size;) {
    size = raw.size;
    walkPyAst(fn.node, (n) => {
      const node = n as Node;
      if (n._type === 'Assign') for (const t of nodes(node.targets)) { if (t._type !== 'Subscript' && t._type !== 'Attribute') bind(t, node.value as Node); }
      else if (n._type === 'AugAssign') { if (carries(node.value as Node)) bind(node.target as Node, node.value as Node); }
      else if (n._type === 'For') bind(node.target as Node, node.iter as Node);
    });
  }
  walkPyAst(fn.node, (n) => {
    // A nested function is visited on its own.
    if (n !== fn.node && /^(?:Async)?FunctionDef$/.test(n._type)) return false;
    const values = htmlValues(n as Node);
    if (values?.some(carries)) emit(xss('Stored or request text formatted into HTML without encoding'), n.lineno || fn.line);
    return undefined;
  });
}

/** `callback + '(' + json + ')'`: the caller names code that runs in the page loading the script. */
function jsonpCallbacks(mod: PyModuleInfo, emit: Emit): void {
  if (!/callback|jsonp/i.test(mod.parsed.content)) return;
  for (const fn of mod.allFunctions) {
    const body = mod.parsed.lines.slice(fn.line - 1, fn.endLine).join('\n');
    if (!/callback|jsonp/i.test(body) || !/json|\.data\b/i.test(body) || /(?:re\.\w+\(|isidentifier|isalnum|escape\()[^\n]*(?:callback|jsonp)|(?:callback|jsonp)\w*\.(?:isidentifier|isalnum)/i.test(body)) continue;
    walkPyAst(fn.node, (n) => {
      if (n !== fn.node && /^(?:Async)?FunctionDef$/.test(n._type)) return false;
      if (n._type !== 'BinOp') return undefined;
      const { op, left, right } = n as unknown as { op: string; left: Node; right: Node };
      let value: Node | undefined;
      if (op === 'Mod' && /^\s*%s\(/.test(extractConstString(left) ?? '')) value = right;
      if (op === 'Add' && /^\s*\(/.test(extractConstString(right) ?? '')) value = left;
      let named = false;
      if (value && value._type !== 'Constant') walkPyAst(value, (v) => { if (/^(?:callback|jsonp\w*)$/i.test(v._type === 'Name' ? String((v as Node).id) : extractConstString(v) ?? '')) named = true; });
      if (named) emit(xss('JSONP callback name written without a check'), n.lineno || fn.line);
      return undefined;
    });
  }
}

/** `mark_safe(self.first_name)`: a text column of the model printed as markup wherever the method is used. */
function markedModelText(mod: PyModuleInfo, emit: Emit): void {
  if (!/mark_safe|Markup|SafeString/.test(mod.parsed.content)) return;
  for (const fn of mod.allFunctions) {
    const cls = fn.className ? mod.classes.get(fn.className) : undefined;
    if (!cls) continue;
    const isText = (n: Node | undefined): boolean => {
      const field = n?._type === 'Attribute' ? /^self\.(\w+)$/.exec(getDottedName(n) ?? '')?.[1] : undefined;
      const type = field ? cls.classAttributes.get(field) : undefined;
      return type?._type === 'Call' && /^(?:Char|Text)Field$/.test(lastName((type as PyCall).func)) && !(type as PyCall).keywords.some((k) => k.arg === 'choices');
    };
    walkPyAst(fn.node, (n) => {
      if (n._type !== 'Call' || !/^(?:mark_safe|SafeString|SafeText|Markup)$/.test(lastName((n as PyCall).func))) return;
      const arg = (n as PyCall).args[0] as Node | undefined;
      if (arg && (isText(arg) || htmlValues(arg)?.some(isText))) emit(xss('Model text field marked safe without encoding'), n.lineno || fn.line);
    });
  }
}

export function checkHtmlOutput(mods: PyModuleInfo[], emitIn: (mod: PyModuleInfo) => Emit): void {
  const web = mods.some((m) => WEB.test(m.parsed.content));
  for (const mod of mods) {
    const emit = emitIn(mod);
    markedModelText(mod, emit);
    if (!web || /^\s*(?:from|import)\s+(?:smtplib|email)\b|send_mail|sendmail/m.test(mod.parsed.content)) continue;
    for (const fn of mod.allFunctions) storedMarkup(mod, fn, emit);
    jsonpCallbacks(mod, emit);
  }
}
