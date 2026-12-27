/** Where a value printed raw in an EJS view comes from: the `render` calls of that view and what the routes take from a request. */
import { posix } from 'node:path';
import type { IngestedFile } from '../../shared/types';
import { getMemberName, getStringValue, nodeText, parseSourceAst, walkAst, type AstNode } from './astParser';
import { isNotShipped } from './filePurpose';
import { NUMERIC, type MarkupSafety } from './jsMarkupSafety';

interface Place { path: string; code: string; node: AstNode | null }
/** `values`: what a request field, or a property filled from one, is stored as. */
interface Server { renders: Map<string, Place[]>; values: Map<string, Place[]>; whole: boolean; anyView: boolean; code: string }

const REQUEST = /^(?:(?:req|request)|ctx\.request)\.(?:body|query|params)$/;
const list = (v: unknown) => ((v as (AstNode | null)[] | undefined) ?? []).filter((x): x is AstNode => !!x);
const viewName = (path: string) => path.replace(/\\/g, '/').replace(/^.*?(?:^|\/)views\//, '').replace(/^\.?\//, '').replace(/\.(?:ejs|html)$/i, '');
const nameOf = (key: AstNode | undefined) => (key?.type === 'Identifier' ? String(key.name) : getStringValue(key as AstNode) ?? '');
const put = (map: Map<string, Place[]>, key: string, place: Place) => map.set(key, [...(map.get(key) ?? []), place]);

export class EjsOrigins {
  private known: Server | undefined;

  constructor(private readonly files: IngestedFile[], private readonly markup: MarkupSafety) {}

  /** `path` is the printed name with its properties, `locals.` left out; true when it cannot hold markup of a visitor. */
  harmless(view: IngestedFile, path: string[]): boolean {
    // `const icons = { home: '<svg …>' }` at the top of the view: the project wrote every value.
    if (path.length > 1 && new RegExp(`\\b(?:const|let|var)\\s+${path[0]}\\s*=\\s*\\{(?:\\s*['"]?[\\w-]+['"]?\\s*:\\s*(?:'[^'\\n]*'|"[^"\\n]*")\\s*,?)+\\s*\\}`).test(view.content)) return true;
    const server = (this.known ??= this.read());
    const last = path[path.length - 1];
    return path.length === 1 ? this.passedSafely(view, last, server) : this.storedSafely(last, server);
  }

  /** Every request field of that name is encoded before it is used, or no request fills it and the server counts or dates it. */
  private storedSafely(field: string, server: Server): boolean {
    if (server.whole || !/^\w+$/.test(field)) return false;
    const values = server.values.get(field) ?? [];
    if (values.length) return values.every((v) => this.encoded(v));
    return NUMERIC.test(field) || new RegExp(`\\b${field}\\s*=\\s*${field}\\s*\\+\\s*\\d|\\$inc\\s*:\\s*\\{[^}]*\\b${field}\\b|\\.${field}(?:\\+\\+|\\s*\\+=\\s*\\d)`).test(server.code);
  }

  /** What the routes hand to the view under this name is encoded or missing. */
  private passedSafely(view: IngestedFile, name: string, server: Server): boolean {
    const chain = this.including(view);
    const declared = new RegExp(`\\b(?:const|let|var|function)\\b[^;%]*\\b${name}\\b|\\b${name}\\b\\s*(?:,\\s*\\w+\\s*)?\\)?\\s*=>|\\binclude\\([^)]*\\b${name}\\s*:|(?<![\\w.=!<>])${name}\\s*=(?!=)[^%"]*%>`);
    if (server.anyView || (NUMERIC.test(name) && server.values.has(name)) || chain.some((v) => declared.test(v.content)) || new RegExp(`\\blocals\\.${name}\\b|\\blocals\\s*(?:=|,)`).test(server.code)) return false;
    const calls = chain.flatMap((v) => server.renders.get(viewName(v.path)) ?? []);
    return calls.length > 0 && calls.every(({ path, code, node }) => !node || (node.type === 'ObjectExpression' && list(node.properties).every((p) =>
      p.type === 'ObjectProperty' && !p.computed && (nameOf(p.key as AstNode) !== name || this.encoded({ path, code, node: p.value as AstNode })))));
  }

  /** The view and those that include it: a part prints what its page was given. */
  private including(view: IngestedFile): IngestedFile[] {
    const chain = [view];
    for (const part of chain) {
      const name = viewName(part.path);
      for (const f of this.files) {
        if (!/\.(?:ejs|html)$/i.test(f.path) || chain.includes(f)) continue;
        const from = posix.dirname(viewName(f.path));
        if ([...f.content.matchAll(/\binclude\(\s*['"]([^'"]+)['"]/g)].some((m) => viewName(m[1]) === name || viewName(posix.join(from, m[1])) === name)) chain.push(f);
      }
    }
    return chain;
  }

  /** The value itself or a call around it (`clean(String(req.body.name || ''))`) is known to encode markup. */
  private encoded({ path, code, node }: Place): boolean {
    if (!node || !this.markup.isSafe(path, code, node)) return false;
    // `count` counts on a page; in a request it is whatever the visitor typed, until it is turned into a number.
    const typed = [...nodeText(code, node).matchAll(/\b(?:body|query|params)\??\.(\w+)/g)].some((m) => NUMERIC.test(m[1]));
    return !typed || /\b(?:Number|parseInt|parseFloat)\s*\(/.test(nodeText(code, node));
  }

  private read(): Server {
    const server: Server = { renders: new Map(), values: new Map(), whole: false, anyView: false, code: '' };
    for (const f of this.files) {
      const path = f.path.replace(/\\/g, '/');
      if (!/\.[cm]?[jt]s$/.test(path) || isNotShipped(path) || f.content.split('\n').some((l) => l.length > 5000)) continue;
      const code = f.content.replace(/\/\*[\s\S]*?\*\/|(?<!:)\/\/.*$/gm, '');
      server.code += `${code}\n`;
      // Messages of a socket are input no request field names.
      if (/\b(?:socket|ws|connection)\.on\(\s*['"](?!connect|close|disconnect|error)/.test(code)) server.whole = true;
      if (!/\.render\(|\b(?:req|request)\b/.test(code)) continue;
      const ast = parseSourceAst(f.content, f.path);
      if (ast) this.readFile(f.path, f.content, ast, server);
      else server.whole = true;
    }
    return server;
  }

  private readFile(path: string, code: string, ast: AstNode, server: Server): void {
    const parents = new Map<AstNode, AstNode | null>();
    walkAst(ast, (n, parent) => {
      parents.set(n, parent);
      if (n.type === 'CallExpression' && getMemberName(n.callee as AstNode) === 'render' && /\b(?:res|reply|response|ctx)$/.test(nodeText(code, (n.callee as AstNode).object as AstNode))) {
        const [view, given] = list(n.arguments);
        const name = view && getStringValue(view);
        if (name) put(server.renders, viewName(name), { path, code, node: given && !/Function/.test(given.type) ? given : null });
        else server.anyView = true;
      }
      if (/^(?:Optional)?MemberExpression$/.test(n.type) && REQUEST.test(nodeText(code, n).replace(/\?\./g, '.'))) this.input({ path, code, node: n }, parent, parents, server);
    }, null, { visited: 0, limit: 400_000 });
  }

  private input(at: Place, parent: AstNode | null, parents: Map<AstNode, AstNode | null>, server: Server): void {
    if (parent && /^(?:Optional)?MemberExpression$/.test(parent.type) && parent.object === at.node && (!parent.computed || getStringValue(parent.property as AstNode))) {
      const { value, holder } = this.around(parent, at, parents);
      put(server.values, getMemberName(parent) ?? getStringValue(parent.property as AstNode)!, { ...at, node: value });
      // `{ title: req.body.heading }` fills `title` too.
      if (holder) put(server.values, holder, { ...at, node: value });
    } else if (parent?.type === 'VariableDeclarator' && (parent.id as AstNode).type === 'ObjectPattern') {
      for (const p of list((parent.id as AstNode).properties)) {
        if (p.type === 'ObjectProperty') put(server.values, nameOf(p.key as AstNode), { ...at, node: null });
        else server.whole = true;
      }
    } else if (!(parent && /^(?:UnaryExpression|IfStatement|BinaryExpression)$/.test(parent.type)) &&
      !/^(?:console\.\w+|Object\.keys|validationResult)$/.test(parent?.type === 'CallExpression' ? nodeText(at.code, parent.callee as AstNode) : '')) server.whole = true;
  }

  /** The outermost harmless expression around a request field, else the field, and the property it is stored in. */
  private around(field: AstNode, at: Place, parents: Map<AstNode, AstNode | null>): { value: AstNode; holder?: string } {
    let value = field;
    let node = field;
    for (let up = parents.get(node); up; up = parents.get(node)) {
      if (up.type === 'CallExpression' && this.markup.isSafe(at.path, at.code, up)) value = up;
      else if (up.type === 'ObjectProperty') return { value, holder: nameOf(up.key as AstNode) };
      else if (up.type === 'AssignmentExpression') return { value, holder: getMemberName(up.left as AstNode) ?? undefined };
      else if (!/^(?:CallExpression|LogicalExpression|ConditionalExpression|AwaitExpression|TSAsExpression|TSNonNullExpression|(?:Optional)?MemberExpression|TemplateLiteral)$/.test(up.type) && !(up.type === 'BinaryExpression' && up.operator === '+')) break;
      node = up;
    }
    return { value };
  }
}
