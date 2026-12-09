import { parse, type ParserPlugin } from '@babel/parser';
import { memoizedSourceParse } from './incrementalParseCache';

export interface AstNode {
  type: string;
  start?: number | null;
  end?: number | null;
  loc?: {
    start: { line: number; column: number };
    end: { line: number; column: number };
  } | null;
  [key: string]: unknown;
}

const MAX_AST_WALK_NODES = 60_000;

export function parseSourceAst(code: string, filePath: string): AstNode | null {
  return memoizedSourceParse(code,filePath,()=>parseFreshSourceAst(code,filePath));
}

function parseFreshSourceAst(code: string, filePath: string): AstNode | null {
  const lower = filePath.toLowerCase();
  const isTs = lower.endsWith('.ts') || lower.endsWith('.tsx');
  const isJsx = lower.endsWith('.tsx') || lower.endsWith('.jsx') || lower.endsWith('.js');

  const plugins: ParserPlugin[] = ['decorators-legacy'];
  if (isTs) plugins.push('typescript');
  if (isJsx) plugins.push('jsx');

  try {
    return parse(code, {
      sourceType: 'unambiguous',
      errorRecovery: true,
      allowReturnOutsideFunction: true,
      plugins,
    }) as unknown as AstNode;
  } catch {
    return null;
  }
}

export function walkAst(
  node: unknown,
  visitor: (n: AstNode, parent: AstNode | null) => boolean | void,
  parent: AstNode | null = null,
  budget: { visited: number; limit: number } = { visited: 0, limit: MAX_AST_WALK_NODES },
): void {
  if (!node || typeof node !== 'object') return;
  if (budget.visited >= budget.limit) return;
  const astNode = node as AstNode;
  if (typeof astNode.type === 'string') {
    budget.visited++;
    const shouldSkipChildren = visitor(astNode, parent);
    if (shouldSkipChildren === false) return;
  }

  for (const key of Object.keys(astNode)) {
    if (key === 'loc' || key === 'start' || key === 'end' || key === 'tokens' || key === 'comments' || key === 'extra') {
      continue;
    }
    const val = astNode[key];
    if (Array.isArray(val)) {
      for (const item of val) {
        if (budget.visited >= budget.limit) return;
        if (item && typeof item === 'object' && typeof (item as AstNode).type === 'string') {
          walkAst(item, visitor, astNode, budget);
        }
      }
    } else if (val && typeof val === 'object' && typeof (val as AstNode).type === 'string') {
      walkAst(val, visitor, astNode, budget);
    }
  }
}

export function nodeText(code: string, node: AstNode | null | undefined): string {
  if (!node || typeof node.start !== 'number' || typeof node.end !== 'number') return '';
  return code.slice(node.start, node.end);
}

export function nodeLine(node: AstNode | null | undefined): number {
  return node?.loc?.start?.line ?? 1;
}

export function nodeCol(node: AstNode | null | undefined): number {
  return (node?.loc?.start?.column ?? 0) + 1;
}

export function getMemberName(node: AstNode | null | undefined): string | null {
  if (!node || (node.type !== 'MemberExpression' && node.type !== 'OptionalMemberExpression')) return null;
  const prop = node.property as AstNode | undefined;
  if (!prop) return null;
  if (!node.computed && prop.type === 'Identifier') return String(prop.name);
  if (node.computed && prop.type === 'StringLiteral') return String(prop.value);
  return null;
}

export function getStringValue(node: AstNode | null | undefined): string | null {
  if (!node) return null;
  if (node.type === 'StringLiteral') return String(node.value);
  if (node.type === 'TemplateLiteral') {
    const exprs = node.expressions as AstNode[] | undefined;
    const quasis = node.quasis as { value?: { cooked?: string; raw?: string } }[] | undefined;
    if ((!exprs || exprs.length === 0) && quasis && quasis.length === 1) {
      return quasis[0].value?.cooked ?? quasis[0].value?.raw ?? '';
    }
  }
  return null;
}
