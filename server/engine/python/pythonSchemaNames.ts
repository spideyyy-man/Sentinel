/** Table and column names a database reports about itself: SQL put together from them holds nothing a client wrote. */
import { extractConstString, extractTargetIdentifiers, getDottedName, getKeywordArg, walkPyAst, type PyAssign, type PyAstNode, type PyBinOp, type PyCall, type PyCompare } from './pythonAstParser';
import type { PyFunctionSymbol, PyModuleInfo } from './pythonModuleGraph';

const SCHEMA_SQL = /\bPRAGMA\s+(?:table_x?info|index_list|foreign_key_list)|\bFROM\s+(?:sqlite_(?:master|schema)|information_schema\.\w+|pg_catalog\.\w+)\b/i;
/** Calls that hand back what they are given, in another shape. */
const RESHAPES = /^(?:list|set|tuple|sorted|dict|enumerate|reversed|zip|frozenset|str)$/;
const INSPECTOR = /\.get_(?:table_names|view_names|columns|pk_constraint)$/;
type Parts = { elts?: PyAstNode[]; values?: PyAstNode[]; value?: PyAstNode; elt?: PyAstNode; body?: PyAstNode; orelse?: PyAstNode; generators?: { target: PyAstNode; iter: PyAstNode }[]; func?: PyAstNode & { attr?: string; value?: PyAstNode } };

class SchemaNames {
  private readonly active = new Set<string>();

  constructor(private readonly mod: PyModuleInfo) {}

  /** Every part of the text is a constant or a name out of the schema. */
  from(node: PyAstNode | null | undefined, line: number, bound = new Map<string, boolean>()): boolean {
    if (!node) return false;
    const n = node as PyAstNode & Parts;
    const all = (parts: PyAstNode[] = []) => parts.every((p) => this.from(p, line, bound));
    switch (n._type as string) {
      case 'Constant': return true;
      case 'JoinedStr': case 'BoolOp': return all(n.values);
      case 'Dict': return all(n.values);
      case 'List': case 'Tuple': case 'Set': return all(n.elts);
      case 'FormattedValue': case 'Subscript': case 'Starred': return this.from(n.value, line, bound);
      case 'IfExp': return all([n.body!, n.orelse!]);
      // `names - {"id"}` keeps a part of the left side, `old & new` a part of both.
      case 'BinOp': return /^(?:Sub|BitAnd)$/.test((node as PyBinOp).op) ? this.from((node as PyBinOp).left, line, bound) : all([(node as PyBinOp).left, (node as PyBinOp).right]);
      case 'ListComp': case 'SetComp': case 'GeneratorExp': {
        const inner = new Map(bound);
        for (const g of n.generators ?? []) for (const name of extractTargetIdentifiers(g.target)) inner.set(name, this.from(g.iter, line, inner));
        return this.from(n.elt, line, inner);
      }
      case 'Name': return bound.get(getDottedName(node)!) ?? this.name(getDottedName(node)!, line);
      case 'Call': return this.call(node as PyCall & Parts, line, all);
      default: return false;
    }
  }

  private function(line: number): PyFunctionSymbol | undefined {
    return this.mod.allFunctions.filter((f) => f.line <= line && line <= f.endLine).sort((a, b) => b.line - a.line)[0];
  }

  private name(name: string, line: number): boolean {
    const fn = this.function(line);
    const key = `${fn?.line ?? 0}:${name}`;
    // A value built from its own earlier self adds nothing new.
    if (this.active.has(key)) return true;
    this.active.add(key);
    const result = this.checked(fn, name, line) || this.values(fn, name, line);
    this.active.delete(key);
    return result;
  }

  private values(fn: PyFunctionSymbol | undefined, name: string, line: number): boolean {
    const given: PyAstNode[] = [];
    if (fn) walkPyAst(fn.node, (n) => {
      if ((n.lineno ?? 0) > line) return;
      if (n._type === 'Assign' && (n as PyAssign).targets.some((t) => extractTargetIdentifiers(t).includes(name))) given.push((n as PyAssign).value);
      else if (n._type === 'AugAssign' && getDottedName((n as unknown as { target: PyAstNode }).target) === name) given.push((n as unknown as { value: PyAstNode }).value);
      else if (n._type === 'For' && extractTargetIdentifiers((n as unknown as { target: PyAstNode }).target).includes(name)) given.push((n as unknown as { iter: PyAstNode }).iter);
      for (const g of (n as PyAstNode & Parts).generators ?? []) if (extractTargetIdentifiers(g.target).includes(name)) given.push(g.iter);
    });
    const at = fn ? fn.params.indexOf(name) : -1;
    if (fn && at >= 0) return given.every((v) => this.from(v, line)) && this.parameter(fn, name, at);
    if (given.length) return given.every((v) => this.from(v, line));
    const top = this.mod.topLevelAssigns.get(name);
    return !!top && this.constant(top.value);
  }

  private constant(node: PyAstNode): boolean {
    const n = node as PyAstNode & Parts;
    return n._type === 'Constant' || (/^(?:List|Tuple|Set|Dict)$/.test(n._type) && (n.elts ?? n.values ?? []).every((v) => this.constant(v)));
  }

  /** `if column not in known: return` above the statement. */
  private checked(fn: PyFunctionSymbol | undefined, name: string, line: number): boolean {
    let found = false;
    if (fn) walkPyAst(fn.node, (n) => {
      const test = (n as unknown as { test?: PyCompare }).test;
      if (n._type !== 'If' || test?._type !== 'Compare' || test.ops[0] !== 'NotIn' || getDottedName(test.left) !== name || (n.end_lineno ?? 0) >= line) return;
      const stops = /^(?:Return|Raise|Continue)$/.test((n as unknown as { body: PyAstNode[] }).body.at(-1)?._type ?? '');
      if (stops && this.from(test.comparators[0], n.lineno ?? 0)) found = true;
    });
    return found;
  }

  /** What the callers in this file hand in; a function other files import may be given anything. */
  private parameter(fn: PyFunctionSymbol, name: string, at: number): boolean {
    if (!fn.name.startsWith('_') || fn.className) return false;
    let calls = 0;
    let safe = true;
    walkPyAst(this.mod.parsed.ast!, (n) => {
      if (!safe || n._type !== 'Call' || getDottedName((n as PyCall).func) !== fn.name) return;
      const call = n as PyCall;
      const given = getKeywordArg(call, name) ?? call.args[at] ?? fn.paramDefaults[name];
      calls++;
      safe = this.from(given, n.lineno ?? 0);
    });
    // A private helper that is named nowhere else never runs.
    return safe && (calls > 0 || this.mod.parsed.content.split(fn.name).length === 2);
  }

  private call(call: PyCall & Parts, line: number, all: (parts?: PyAstNode[]) => boolean): boolean {
    const name = getDottedName(call.func) ?? '';
    const method = call.func?.attr ?? '';
    if (/^(?:len|int|float)$/.test(name) || INSPECTOR.test(name)) return true;
    if (RESHAPES.test(name)) return all(call.args);
    if (/^(?:join|format)$/.test(method)) return all([call.func!.value!, ...call.args, ...call.keywords.map((k) => k.value)]);
    // `CONFLICTS.get(table)` picks an entry of a table the code spells out.
    if (method === 'get') return this.from(call.func!.value, line);
    if (/^fetch(?:all|one|many)$/.test(method)) return this.readsSchema(call.func!.value!, line);
    const own = call.func?._type === 'Name' ? this.mod.functions.get(name) : undefined;
    return !!own && this.returns(own);
  }

  /** The last statement run on this cursor asks for the schema. */
  private readsSchema(cursor: PyAstNode, line: number): boolean {
    const held = cursor._type === 'Call' ? null : getDottedName(cursor);
    const fn = this.function(line);
    let sql: string | null = null;
    const executed = (n: PyAstNode | undefined) => (n?._type === 'Call' && (n as PyCall & Parts).func?.attr === 'execute' ? this.text((n as PyCall).args[0]) : null);
    if (!held) return SCHEMA_SQL.test(executed(cursor) ?? '');
    if (fn) walkPyAst(fn.node, (n) => {
      if ((n.lineno ?? 0) > line) return;
      if (n._type === 'Assign' && (n as PyAssign).targets.some((t) => getDottedName(t) === held)) sql = executed((n as PyAssign).value);
      else if (n._type === 'Call' && getDottedName((n as PyCall).func) === `${held}.execute`) sql = executed(n);
    });
    return SCHEMA_SQL.test(sql ?? '');
  }

  private text(node: PyAstNode | undefined): string {
    return node?._type === 'JoinedStr' ? ((node as PyAstNode & Parts).values ?? []).map((v) => extractConstString(v) ?? '').join('') : extractConstString(node) ?? '';
  }

  private returns(fn: PyFunctionSymbol): boolean {
    const values: PyAstNode[] = [];
    walkPyAst(fn.node, (n) => { if (n._type === 'Return') values.push((n as unknown as { value: PyAstNode }).value); });
    return values.length > 0 && values.every((v) => this.from(v, v?.lineno ?? 0));
  }
}

/** Whether the SQL text at this line is put together only from constants and the database's own table and column names. */
export function namesComeFromSchema(mod: PyModuleInfo, text: PyAstNode, line: number): boolean {
  // Most files never ask, so they are not walked.
  return (SCHEMA_SQL.test(mod.parsed.content) || /\binspect\(/.test(mod.parsed.content)) && new SchemaNames(mod).from(text, line);
}
