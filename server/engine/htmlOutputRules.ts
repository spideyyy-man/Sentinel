/**
 * JS/TS values written by hand into HTML and window messages: stored rows in response markup,
 * placeholder renderers, JSON inside a template's script block, and `postMessage` without an origin.
 */
import type { IngestedFile } from '../../shared/types';
import { getMemberName, getStringValue, nodeLine, nodeText, parseSourceAst, walkAst, type AstNode } from './astParser';
import { args, isFunction, keyName, markupParts, report, SANITIZED, type Parsed } from './jsSecurityRules';
import type { RawDetection } from './layer1ConfigSecrets';

/** Where a value came from: a request field, a database result, or one column of it. */
type Kind = 'request' | 'stored' | 'column' | null;

const DB_OBJECT = /\b(?:db|database|pool|conn|connection|knex|prisma|sequelize|models?|\w*[rR]epo(?:sitory)?)\b|\.prepare\(|\bcollection\(/;
const DB_READ = /^(?:find(?!Index$|Last)\w*|query|all|get|each|execute|select)$/;
const LIST_CALL = /^(?:map|forEach|flatMap|filter|sort|slice|reverse|concat)$/;
/** Columns the server writes itself or the database keeps as numbers, dates and flags. */
const SERVER_COLUMN = /^(?:id|_id|n|uuid|count|total|sum|price|amount|qty|quantity|age|year|rating|score|stars|size|length|private|public|date|time|timestamp|role|status|(?:is|has)_?[A-Z_]\w*|\w*(?:Id|_id|At|_at|Count|_count|Date|_date|Hash|_hash))$/;

function isDatabaseRead(code: string, call: AstNode): boolean {
  const callee = call.callee as AstNode;
  const name = getMemberName(callee) ?? '';
  if (!DB_READ.test(name)) return false;
  const object = nodeText(code, callee.object as AstNode);
  return DB_OBJECT.test(object) || (name.startsWith('find') && /^(?:\w+\.)*[A-Z]\w*$/.test(object));
}

/** Names bound to request fields and database results in one file, each valid inside its own function. */
function valueKinds(p: Parsed): (n: AstNode | undefined) => Kind {
  const functions: AstNode[] = [];
  const names = new Map<AstNode, string>();
  walkAst(p.ast, (n) => {
    if (isFunction(n)) functions.push(n);
    if (n.type === 'FunctionDeclaration' && n.id) names.set(n, String((n.id as AstNode).name));
    if (n.type === 'VariableDeclarator' && isFunction(n.init as AstNode)) names.set(n.init as AstNode, String((n.id as AstNode).name));
  });
  const scopeAt = (pos: number) => functions.reduce<AstNode>((best, f) => (f.start! <= pos && pos < f.end! && f.end! - f.start! < best.end! - best.start! ? f : best), p.ast);
  let bindings: { name: string; kind: Kind; scope: AstNode }[] = [];
  /** Functions of this file that return a row. */
  const producers = new Set<string>();

  const kindOf = (n: AstNode | null | undefined): Kind => {
    if (!n) return null;
    if (n.type === 'AwaitExpression') return kindOf(n.argument as AstNode);
    if (n.type === 'LogicalExpression') return kindOf(n.left as AstNode) ?? kindOf(n.right as AstNode);
    if (n.type === 'ConditionalExpression') return kindOf(n.consequent as AstNode) ?? kindOf(n.alternate as AstNode);
    if (n.type === 'Identifier') {
      let best: (typeof bindings)[number] | undefined;
      for (const b of bindings) {
        if (b.name === n.name && b.scope.start! <= n.start! && n.start! < b.scope.end! && (!best || b.scope.end! - b.scope.start! <= best.scope.end! - best.scope.start!)) best = b;
      }
      return best?.kind ?? null;
    }
    if (n.type === 'MemberExpression' || n.type === 'OptionalMemberExpression') {
      if (/^(?:req|request|ctx\.request|ctx)\??\.(?:body|query|params)\b/.test(nodeText(p.code, n))) return 'request';
      const held = kindOf(n.object as AstNode);
      return held === 'stored' ? (n.computed ? 'stored' : 'column') : held;
    }
    if (n.type !== 'CallExpression' && n.type !== 'OptionalCallExpression') return null;
    if (isDatabaseRead(p.code, n)) return 'stored';
    const callee = n.callee as AstNode;
    if (callee.type === 'Identifier') return producers.has(String(callee.name)) ? 'stored' : null;
    return /^(?:filter|sort|slice|reverse|concat|lean|exec|toArray|toJSON)$/.test(getMemberName(callee) ?? '') ? kindOf(callee.object as AstNode) : null;
  };
  const bind = (target: AstNode | undefined, kind: Kind, scope: AstNode): void => {
    if (target?.type === 'Identifier') bindings.push({ name: String(target.name), kind, scope });
    else if (target?.type === 'AssignmentPattern') bind(target.left as AstNode, kind, scope);
    else if (target?.type === 'ArrayPattern') for (const e of target.elements as AstNode[]) bind(e, kind, scope);
    else if (target?.type === 'ObjectPattern') for (const e of target.properties as AstNode[]) bind((e.value ?? e.argument) as AstNode, kind === 'stored' ? 'column' : kind, scope);
  };
  const element = (kind: Kind): Kind => (kind === 'column' ? 'stored' : kind);

  // A helper that returns another helper's row takes one more pass each.
  for (let pass = 0; pass < 3; pass++) {
    const found = producers.size;
    bindings = [];
    walkAst(p.ast, (n) => {
      if (n.type === 'VariableDeclarator' && n.init) bind(n.id as AstNode, kindOf(n.init as AstNode), scopeAt(n.start!));
      else if (n.type === 'AssignmentExpression' && (n.left as AstNode).type === 'Identifier') {
        const kind = kindOf(n.right as AstNode);
        if (kind) bind(n.left as AstNode, kind, scopeAt(n.start!));
      } else if (n.type === 'ForOfStatement') {
        const left = n.left as AstNode;
        bind(left.type === 'VariableDeclaration' ? (left.declarations as AstNode[])[0].id as AstNode : left, element(kindOf(n.right as AstNode)), scopeAt(n.start!));
      } else if (n.type === 'CallExpression') {
        const method = getMemberName(n.callee as AstNode) ?? '';
        const callback = args(n).find(isFunction);
        const params = (callback?.params as AstNode[] | undefined) ?? [];
        if (!callback || !params.length) return;
        if (isDatabaseRead(p.code, n)) bind(params[1], 'stored', callback);
        else if (method === 'then') bind(params[0], kindOf((n.callee as AstNode).object as AstNode), callback);
        else if (LIST_CALL.test(method)) bind(params[0], element(kindOf((n.callee as AstNode).object as AstNode)), callback);
      } else if (n.type === 'ReturnStatement' || (n.type === 'ArrowFunctionExpression' && (n.body as AstNode).type !== 'BlockStatement')) {
        const fn = n.type === 'ReturnStatement' ? scopeAt(n.start!) : n;
        const name = names.get(fn);
        if (name && kindOf((n.argument ?? n.body) as AstNode) === 'stored') producers.add(name);
      }
    });
    if (producers.size === found) break;
  }
  return kindOf;
}

/** `<p>${comment.body}</p>` sent as a page: a column someone else typed, with no encoding. */
function storedMarkup(p: Parsed, out: RawDetection[]) {
  if (!/['"](?:text\/)?html\b|\bres(?:ponse)?(?:\.status\([^)]*\))?\.(?:send|write|end)\(/.test(p.code) || !/<[a-z]\w*[\s>]/i.test(p.code) || /sendMail|nodemailer/i.test(p.code)) return;
  const kindOf = valueKinds(p);
  const seen = new Set<number>();
  walkAst(p.ast, (n, parent) => {
    if (n.type !== 'TemplateLiteral' && !(n.type === 'BinaryExpression' && n.operator === '+' && parent?.type !== 'BinaryExpression')) return;
    const values: AstNode[] = [];
    const text: string[] = [];
    markupParts(n, values, text);
    if (!/<\/?[a-z][\w-]*[\s>/]/i.test(text.join(' '))) return;
    const raw = values.filter((v) => kindOf(v) === 'column' && !SERVER_COLUMN.test(getMemberName(v) ?? String(v.name ?? '')) && !seen.has(v.start!));
    raw.forEach((v) => seen.add(v.start!));
    if (raw.length) report(p, 'BE-STORED-HTML', raw[0], out);
  });
}

/** `template.replace(/{{(\w+)}}/g, (_, key) => data[key])`: a home-made template engine that does not encode. */
function placeholderRenderers(p: Parsed, out: RawDetection[]) {
  if (!/\.html['"`]|['"](?:text\/)?html['"]/.test(p.code)) return;
  walkAst(p.ast, (n) => {
    if (n.type !== 'CallExpression' || !/^replace(?:All)?$/.test(getMemberName(n.callee as AstNode) ?? '')) return;
    const [pattern, fn] = args(n);
    if (pattern?.type !== 'RegExpLiteral' || !/^(?:\\?\{){2}|^\\?\$\\?\{|^<%/.test(String(pattern.pattern)) || !isFunction(fn)) return;
    const key = ((fn.params as AstNode[])[1] ?? {}).name;
    const body = nodeText(p.code, fn.body as AstNode);
    if (key && new RegExp(`\\[\\s*${String(key)}(?:\\.trim\\(\\))?\\s*\\]`).test(body) && !SANITIZED.test(body)) report(p, 'BE-STORED-HTML', n, out);
  });
}

/** What handlers pass to each view: `res.render('list', { users })` gives view `list` a key `users`. */
export function viewLocals(files: Parsed[]): Map<string, Set<string>> {
  const views = new Map<string, Set<string>>();
  for (const p of files) {
    if (!/\.render\(/.test(p.code)) continue;
    const kindOf = valueKinds(p);
    walkAst(p.ast, (n) => {
      if (n.type !== 'CallExpression' || getMemberName(n.callee as AstNode) !== 'render') return;
      const [view, locals] = args(n);
      const name = getStringValue(view)?.split('/').pop()?.replace(/\.\w+$/, '');
      if (!name || locals?.type !== 'ObjectExpression') return;
      for (const prop of locals.properties as AstNode[]) {
        if (prop.type === 'ObjectProperty' && kindOf(prop.value as AstNode)) views.set(name, (views.get(name) ?? new Set()).add(keyName(prop)));
      }
    });
  }
  return views;
}

/** JSON leaves `</script>` as it is, so outside text printed raw in a script block can close it. */
export function jsonInScript(file: IngestedFile, path: string, views: Map<string, Set<string>>, out: RawDetection[]) {
  const outside = views.get(path.split('/').pop()!.replace(/\.\w+$/, ''));
  if (!outside) return;
  for (const m of file.content.matchAll(/<%-\s*JSON\.stringify\(([\s\S]*?)\)\s*;?\s*[-_]?%>/g)) {
    const before = file.content.slice(0, m.index).toLowerCase();
    if (before.lastIndexOf('<script') <= before.lastIndexOf('</script')) continue;
    const expr = m[1].replace(/'[^']*'|"[^"]*"/g, '').replace(/\b\w+\s*:/g, '');
    if (/replace|escape/i.test(m[0]) || ![...expr.matchAll(/(?<![.\w$])[A-Za-z_$][\w$]*/g)].some((v) => outside.has(v[0]))) continue;
    report({ file, path, ast: { type: 'File' }, code: file.content }, 'FE-RAW-HTML-TEMPLATE', { type: 'File' }, out, before.split('\n').length);
  }
}

const SECRET_WORD = /(?:token|secret|password|passwd|jwt|session|session_?id|credentials?|api_?key)$/i;

/** Window messages: a listener that takes data from any site, and a secret posted to any site. */
export function windowMessages(p: Parsed, out: RawDetection[], inlineHandlers: boolean, offset = 0) {
  if (!/postMessage|['"]message['"]|onmessage/.test(p.code)) return;
  const worker = /worker/i.test(p.path) || /\b(?:skipWaiting|importScripts|WorkerGlobalScope)\b/.test(p.code);
  const resolve = (h: AstNode | undefined, inline = inlineHandlers): AstNode | undefined => {
    if (isFunction(h)) return inline ? h : undefined;
    if (h?.type !== 'Identifier') return undefined;
    let fn: AstNode | undefined;
    walkAst(p.ast, (n) => {
      if ((n.type === 'FunctionDeclaration' || (n.type === 'VariableDeclarator' && isFunction(n.init as AstNode))) && (n.id as AstNode | undefined)?.name === h.name) fn = n.type === 'FunctionDeclaration' ? n : (n.init as AstNode);
    });
    return fn;
  };
  walkAst(p.ast, (n) => {
    let handler: AstNode | undefined;
    if (n.type === 'AssignmentExpression' && /^window\.onmessage$/.test(nodeText(p.code, n.left as AstNode))) handler = resolve(n.right as AstNode, true);
    if (n.type === 'CallExpression') {
      const list = args(n);
      const callee = nodeText(p.code, n.callee as AstNode);
      if (/^(?:(?:window|self|globalThis)\.)?addEventListener$/.test(callee) && getStringValue(list[0]) === 'message') handler = resolve(list[1]);
      if (/(?:^|\.)postMessage$/.test(callee) && list[1] && /^['"`]\*['"`]$|targetOrigin\s*:\s*['"`]\*/.test(nodeText(p.code, list[1]))) {
        let secret = false;
        walkAst(list[0], (v) => { if (v.type === 'Identifier' && SECRET_WORD.test(String(v.name))) secret = true; });
        if (secret) report(p, 'FE-POSTMESSAGE-TRUST', n, out, offset + nodeLine(n));
      }
    }
    if (!handler || worker) return;
    const text = nodeText(p.code, handler).replace(/\blocation\.origin\b/g, '');
    if (/\bdata\b/.test(text) && !/\borigin\b|\.source\b/.test(text)) report(p, 'FE-POSTMESSAGE-TRUST', n, out, offset + nodeLine(n));
  });
}

/** The same message rules for the script blocks of a page, template or component. */
export function inlineWindowMessages(file: IngestedFile, path: string, out: RawDetection[]) {
  if (!/postMessage|['"]message['"]|onmessage/.test(file.content)) return;
  for (const m of file.content.matchAll(/<script\b(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)) {
    const code = m[1].replace(/\{\{[\s\S]*?\}\}|\{%[\s\S]*?%\}|<%[\s\S]*?%>/g, (tag) => `0${'\n'.repeat(tag.split('\n').length - 1)}`);
    const ast = parseSourceAst(code, `${path}${/\.(?:svelte|vue)$/i.test(path) ? '.ts' : '.js'}`);
    if (ast) windowMessages({ file, path, ast, code }, out, true, file.content.slice(0, m.index + m[0].indexOf('>') + 1).split('\n').length - 1);
  }
}

export function htmlOutputRules(p: Parsed, out: RawDetection[]) {
  storedMarkup(p, out);
  placeholderRenderers(p, out);
}
