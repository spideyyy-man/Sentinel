/**
 * What a schema lets through. `z.string()` and even `.url()` keep the text of the visitor; a number, an enum, a UUID or a
 * pattern does not. Checking a request with a schema therefore cleans some of its fields, never all of them.
 */
import { getMemberName, getStringValue, nodeText, walkAst, type AstNode } from './astParser';

export interface Schema {
  /** The checked value is itself free text: `z.string().parse(req.body.name)` */
  text: boolean;
  /** Fields, at any depth, that still hold text of the visitor */
  fields: Set<string>;
  /** Objects of any shape may be left in it */
  objects: boolean;
  /** The fields, at any depth, those objects may be in; undefined when it can be any field */
  open?: Set<string>;
}

const BUILDER = String.raw`\b(?:z|zod|[jJ]oi|yup|Yup)\s*\.\s*`;
const MAKES_SCHEMA = new RegExp(`^${BUILDER}\\w+\\(`);
const LOOSE = new RegExp(`${BUILDER}(?:coerce\\.string|string|url|any|unknown|record|mixed)\\(|\\.(?:passthrough|loose)\\(`);
const CHECKED = /\.(?:uuid|guid|cuid2?|ulid|nanoid|regex|pattern|matches|email|ip|ipv4|ipv6|cidr|datetime|date|time|isoDate|hex|alphanum|token|valid|oneOf|refine|superRefine|test|custom|transform|enum|pipe)\(/;

const inner = (node: AstNode): AstNode => (/^TS(?:As|Satisfies|NonNull)/.test(node.type) || node.type === 'ParenthesizedExpression' ? inner(node.expression as AstNode) : node);

export class Schemas {
  private readonly known = new Map<string, { code: string; node: AstNode }[]>();

  constructor(files: { ast: AstNode; file: { path: string; content: string } }[]) {
    for (const { ast, file } of files) {
      if (!new RegExp(BUILDER).test(file.content)) continue;
      walkAst(ast, (n) => {
        const name = (n.id as AstNode | undefined)?.name;
        if (n.type !== 'VariableDeclarator' || !name || !n.init) return;
        const place = { code: file.content, node: inner(n.init as AstNode) };
        // `CreateUser.extend({…})` is a schema because CreateUser is one.
        if (!MAKES_SCHEMA.test(nodeText(place.code, place.node)) && !/^\w+\s*\.(?:extend|merge|partial|pick|omit|strict|refine|superRefine|and|keys|concat)\(/.test(nodeText(place.code, place.node))) return;
        for (const key of [`${file.path}#${name}`, String(name)]) this.known.set(key, [...(this.known.get(key) ?? []), place]);
      });
    }
  }

  /** The schema `callee` is called on, as in `Body.safeParse(…)`; undefined when it is not one of the project's. */
  of(path: string, code: string, node: AstNode): Schema | undefined {
    const schema: Schema = { text: false, fields: new Set(), objects: false, open: new Set() };
    return this.read(path, code, inner(node), schema, 0) ? schema : undefined;
  }

  /** Fields of a schema written as a call, or as the plain object `{ city: z.string() }`. */
  shape(path: string, code: string, node: AstNode): Schema {
    const schema: Schema = { text: false, fields: new Set(), objects: false, open: new Set() };
    if (!this.read(path, code, inner(node), schema, 0)) this.add(path, code, inner(node), schema, 0);
    return schema;
  }

  private read(path: string, code: string, node: AstNode, into: Schema, depth: number): boolean {
    if (depth > 4) return false;
    if (MAKES_SCHEMA.test(nodeText(code, node))) {
      this.add(path, code, node, into, depth);
      return true;
    }
    // `Body`, `schemas.Body`, `Body.partial()`
    let root = node;
    while (root.type === 'CallExpression') root = inner((root.callee as AstNode).object as AstNode ?? root.callee as AstNode);
    const name = root.type === 'Identifier' ? String(root.name) : getMemberName(root);
    const places = name ? this.known.get(`${path}#${name}`) ?? this.known.get(name) : undefined;
    if (!places) return false;
    for (const place of places) if (place.node !== node) this.read(path, place.code, place.node, into, depth + 1);
    if (node.type === 'CallExpression') this.add(path, code, node, into, depth);
    return true;
  }

  private add(path: string, code: string, node: AstNode, into: Schema, depth: number): void {
    let object = false;
    walkAst(node, (n) => {
      if (/Function/.test(n.type)) return false;
      if (n.type !== 'ObjectProperty') return;
      const name = String((n.key as AstNode).name ?? getStringValue(n.key as AstNode) ?? '');
      const value = inner(n.value as AstNode);
      const text = nodeText(code, value);
      const nested: Schema = { text: false, fields: new Set(), objects: false, open: new Set() };
      if (!/^\w[\w.]*(?:\(|$)/.test(text)) return;
      if (!this.read(path, code, value, nested, depth + 1)) return;
      object = true;
      if (nested.text || nested.fields.size > 0) into.fields.add(name);
      for (const f of nested.fields) into.fields.add(f);
      if (nested.objects) into.open?.add(name);
      if (nested.open) for (const f of nested.open) into.open?.add(f);
      else into.open = undefined;
      into.objects ||= nested.objects;
      return false;
    });
    const text = nodeText(code, node);
    if (new RegExp(`${BUILDER}(?:any|unknown|record|mixed)\\(|\\.(?:passthrough|loose)\\(`).test(text)) into.objects = true;
    if (/\.(?:passthrough|loose|catchall)\(/.test(text)) into.open = undefined;
    if (!object && LOOSE.test(text) && !CHECKED.test(text)) into.text = true;
  }
}
