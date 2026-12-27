import type { IngestedFile } from '../../shared/types';
import {
  type AstNode,
  getMemberName,
  getStringValue,
  nodeLine,
  nodeText,
  parseSourceAst,
  walkAst,
} from './astParser';

const JS_TS_EXTENSIONS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'];

export interface CrossFileAnalysisBudget {
  maxModules: number;
  maxImportDepth: number;
  maxCallDepth: number;
  maxCallEdges: number;
  maxTaintSteps: number;
  maxAnalysisMs: number;
  abortSignal?: AbortSignal;
}

export const DEFAULT_CROSS_FILE_BUDGET: CrossFileAnalysisBudget = {
  maxModules: 1000,
  maxImportDepth: 8,
  maxCallDepth: 6,
  maxCallEdges: 100_000,
  maxTaintSteps: 5_000_000,
  maxAnalysisMs: 60_000,
};

export interface IndexedFunction {
  id: string;
  name: string;
  file: IngestedFile;
  node: AstNode;
  params: AstNode[];
  body: AstNode;
  line: number;
  exported: boolean;
  isDefaultExport: boolean;
  ownerObject?: string;
}

export interface ImportBinding {
  localName: string;
  importedName: string; // 'default', '*', or named export
  targetFilePath: string;
}

export interface ReExportBinding {
  exportedName: string; // '*' for `export * from`, or specific exported identifier
  importedName: string; // 'default', '*', or named export in target module
  targetFilePath: string;
}

export interface RawInstanceBinding {
  varName: string; // e.g., 'userDAO' or 'this.userDAO'
  ctorExpr: AstNode; // Identifier or MemberExpression inside `new Ctor(...)`
  enclosingOwner?: string;
}

export interface ResolvedInstanceBinding {
  varName: string;
  targetFilePath: string;
  ownerName: string;
  enclosingOwner?: string;
}

export interface RawAliasBinding {
  varName: string;
  expr: AstNode; // e.g., `sessionHandler.isLoggedInMiddleware` or `require('./x').fn`
  enclosingOwner?: string;
}

export interface ResolvedFunctionRef {
  targetMod: ParsedModule;
  fn: IndexedFunction;
}

export interface ExpressRouteMiddlewareRef {
  exprText: string;
  line: number;
  resolved: ResolvedFunctionRef | null;
  inlineNode?: AstNode;
  rawNode?: AstNode;
  routerObject?: string;
}

export interface ExpressRouteRecord {
  id: string;
  method: 'get' | 'post' | 'put' | 'patch' | 'delete' | 'all';
  routePath: string;
  registrationFile: string;
  registrationLine: number;
  routerObject: string;
  middlewares: ExpressRouteMiddlewareRef[];
  handler: ExpressRouteMiddlewareRef | null;
  hasUnresolvedMiddleware: boolean;
}

export interface ParsedModule {
  file: IngestedFile;
  ast: AstNode;
  functionsByName: Map<string, IndexedFunction>;
  methodsByOwner: Map<string, Map<string, IndexedFunction>>;
  constructorsByOwner: Map<string, { params: AstNode[]; body: AstNode }>;
  exportedFunctions: Map<string, IndexedFunction>;
  exportedOwners: Map<string, string>; // exportedName -> local ownerName (class/constructor/object)
  defaultExport?: IndexedFunction;
  defaultExportOwner?: string;
  imports: Map<string, ImportBinding>;
  reExports: ReExportBinding[];
  rawInstanceBindings: RawInstanceBinding[];
  instanceBindings: Map<string, ResolvedInstanceBinding>;
  rawAliasBindings: RawAliasBinding[];
  aliasBindings: Map<string, ResolvedFunctionRef>;
  rawExpressRoutes: Array<{
    method: 'get' | 'post' | 'put' | 'patch' | 'delete' | 'all';
    routePath: string;
    line: number;
    routerObject: string;
    argNodes: AstNode[];
  }>;
  routerUseMiddlewares: ExpressRouteMiddlewareRef[];
}

export interface CrossFileGraphMetrics {
  indexingDurationMs: number;
  modulesTotalSeen: number;
  modulesParsed: number;
  modulesParseFailed: number;
  modulesSkippedByBudget: number;
  resolvedLocalImports: number;
  unresolvedLocalImports: number;
  unresolvedImportSamples: string[];
  functionsIndexed: number;
  reExportsResolved: number;
  pathAliasesResolved: number;
  constructorInstancesResolved: number;
  expressRoutesIndexed: number;
  expressRoutesResolved: number;
  budgetExhaustedReasons: string[];
  cancelled: boolean;
}

export interface ProjectTaintGraph {
  modulesByPath: Map<string, ParsedModule>;
  allModules: ParsedModule[];
  expressRoutes: ExpressRouteRecord[];
  budget: CrossFileAnalysisBudget;
  metrics: CrossFileGraphMetrics;
}

interface PathAliasRule {
  configDir: string;
  baseDir: string;
  prefix: string;
  suffix: string;
  targets: string[];
}

function normalizePath(p: string): string {
  const parts = p.replace(/\\/g, '/').replace(/^\.\//, '').split('/');
  const resolved: string[] = [];
  for (const part of parts) {
    if (!part || part === '.') continue;
    if (part === '..') {
      resolved.pop();
    } else {
      resolved.push(part);
    }
  }
  return resolved.join('/');
}

function directoryOf(filePath: string): string {
  const norm = normalizePath(filePath);
  const idx = norm.lastIndexOf('/');
  return idx === -1 ? '' : norm.slice(0, idx);
}

export function isJsTsFilePath(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  return JS_TS_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

function stripJsonCommentsAndTrailingCommas(raw: string): string {
  // Remove single-line and multi-line comments while preserving string literals
  let out = '';
  let inString = false;
  let escaped = false;
  let i = 0;
  while (i < raw.length) {
    const ch = raw[i];
    const next = raw[i + 1];
    if (inString) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      i++;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      i++;
      continue;
    }
    if (ch === '/' && next === '/') {
      i += 2;
      while (i < raw.length && raw[i] !== '\n') i++;
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < raw.length && !(raw[i] === '*' && raw[i + 1] === '/')) i++;
      i += 2;
      continue;
    }
    out += ch;
    i++;
  }
  return out.replace(/,\s*([}\]])/g, '$1');
}

function parseTsConfigPathAliases(files: IngestedFile[]): PathAliasRule[] {
  const rules: PathAliasRule[] = [];
  for (const file of files) {
    const baseName = normalizePath(file.path).split('/').pop()?.toLowerCase() || '';
    if (baseName !== 'tsconfig.json' && baseName !== 'jsconfig.json') continue;
    try {
      const cleaned = stripJsonCommentsAndTrailingCommas(file.content);
      const parsed = JSON.parse(cleaned) as {
        compilerOptions?: {
          baseUrl?: string;
          paths?: Record<string, string[]>;
        };
      };
      const opts = parsed?.compilerOptions;
      if (!opts) continue;
      const configDir = directoryOf(file.path);
      const baseDir = opts.baseUrl
        ? normalizePath(configDir ? `${configDir}/${opts.baseUrl}` : opts.baseUrl)
        : configDir;

      if (opts.paths && typeof opts.paths === 'object') {
        for (const [pattern, targetList] of Object.entries(opts.paths)) {
          if (!Array.isArray(targetList) || targetList.length === 0) continue;
          const starIdx = pattern.indexOf('*');
          const prefix = starIdx === -1 ? pattern : pattern.slice(0, starIdx);
          const suffix = starIdx === -1 ? '' : pattern.slice(starIdx + 1);
          rules.push({
            configDir,
            baseDir,
            prefix,
            suffix,
            targets: targetList.filter((t): t is string => typeof t === 'string'),
          });
        }
      }
    } catch {
      // Malformed tsconfig.json/jsconfig.json must never fail static analysis
    }
  }
  return rules;
}

function matchFileInKnownPaths(joined: string, knownPaths: Set<string>): string | null {
  const norm = normalizePath(joined);
  if (knownPaths.has(norm)) return norm;

  // Strip .js/.mjs/.cjs extension for TypeScript ESM imports (`import ... from './foo.js'`)
  const withoutJs = norm.replace(/\.(?:js|mjs|cjs)$/i, '');
  for (const ext of JS_TS_EXTENSIONS) {
    if (knownPaths.has(`${norm}${ext}`)) return `${norm}${ext}`;
    if (withoutJs !== norm && knownPaths.has(`${withoutJs}${ext}`)) return `${withoutJs}${ext}`;
  }
  for (const ext of JS_TS_EXTENSIONS) {
    if (knownPaths.has(`${norm}/index${ext}`)) return `${norm}/index${ext}`;
  }
  return null;
}

interface ResolvedImportOutcome {
  target: string | null;
  wasAlias: boolean;
  isLocalCandidate: boolean;
}

function isNonCodeAssetSpecifier(specifier: string): boolean {
  return /\.(?:json|css|scss|sass|less|svg|png|jpe?g|gif|webp|ico|woff2?|ttf|eot|html?|md|txt|ya?ml|xml|graphql|gql|wasm)(?:\?.*)?$/i.test(
    specifier,
  );
}

function resolveImportPath(
  fromFilePath: string,
  specifier: string,
  knownPaths: Set<string>,
  aliasRules: PathAliasRule[],
): ResolvedImportOutcome {
  // Ignore non-JS/TS static data/asset imports (e.g. `../package.json`, `./styles.css`)
  if (isNonCodeAssetSpecifier(specifier)) {
    return { target: null, wasAlias: false, isLocalCandidate: false };
  }

  // 1. Relative local imports: `./...` or `../...`
  if (specifier.startsWith('./') || specifier.startsWith('../')) {
    const dir = directoryOf(fromFilePath);
    const joined = normalizePath(dir ? `${dir}/${specifier}` : specifier);
    const matched = matchFileInKnownPaths(joined, knownPaths);
    return { target: matched, wasAlias: false, isLocalCandidate: true };
  }

  // 2. Configured tsconfig/jsconfig path aliases (e.g. `@/*`, `@services/*`)
  for (const rule of aliasRules) {
    const matchesPrefix = specifier.startsWith(rule.prefix);
    const matchesSuffix = rule.suffix ? specifier.endsWith(rule.suffix) : true;
    if (!matchesPrefix || !matchesSuffix) continue;
    if (specifier.length < rule.prefix.length + rule.suffix.length) continue;

    const wildcardMatch = specifier.slice(
      rule.prefix.length,
      rule.suffix ? specifier.length - rule.suffix.length : undefined,
    );
    for (const targetPattern of rule.targets) {
      const substituted = targetPattern.includes('*')
        ? targetPattern.replace('*', wildcardMatch)
        : targetPattern;
      const joined = rule.baseDir ? `${rule.baseDir}/${substituted}` : substituted;
      const matched = matchFileInKnownPaths(joined, knownPaths);
      if (matched) {
        return { target: matched, wasAlias: true, isLocalCandidate: true };
      }
    }
    return { target: null, wasAlias: true, isLocalCandidate: true };
  }

  // Bare external package (node_modules / built-in) — intentionally unresolved
  return { target: null, wasAlias: false, isLocalCandidate: false };
}

function registerFunction(mod: ParsedModule, fn: IndexedFunction): void {
  if (fn.ownerObject) {
    let m = mod.methodsByOwner.get(fn.ownerObject);
    if (!m) {
      m = new Map();
      mod.methodsByOwner.set(fn.ownerObject, m);
    }
    m.set(fn.name, fn);
  } else {
    mod.functionsByName.set(fn.name, fn);
  }
  if (fn.exported && !fn.ownerObject) {
    mod.exportedFunctions.set(fn.name, fn);
  }
  if (fn.isDefaultExport && !fn.ownerObject) {
    mod.defaultExport = fn;
  }
}

/**
 * Indexes `this.<method> = (...) => ...` and `this.<method> = function(...) { ... }`
 * inside a CommonJS/ES5 constructor function (e.g., `function UserDAO(db) { this.validateLogin = ... }`).
 */
function indexConstructorThisMethods(
  file: IngestedFile,
  ownerName: string,
  fnBody: AstNode | undefined,
  exported: boolean,
  mod: ParsedModule,
): void {
  if (!fnBody || fnBody.type !== 'BlockStatement') return;
  const stmts = (fnBody.body as AstNode[] | undefined) || [];
  for (const stmt of stmts) {
    if (stmt.type === 'ExpressionStatement') {
      const expr = stmt.expression as AstNode | undefined;
      if (expr?.type === 'AssignmentExpression' && expr.operator === '=') {
        const left = expr.left as AstNode | undefined;
        const right = expr.right as AstNode | undefined;
        if (
          left?.type === 'MemberExpression' &&
          !left.computed &&
          (left.object as AstNode | undefined)?.type === 'ThisExpression' &&
          (left.property as AstNode | undefined)?.type === 'Identifier'
        ) {
          const propName = String((left.property as AstNode).name);
          if (
            right &&
            (right.type === 'ArrowFunctionExpression' || right.type === 'FunctionExpression') &&
            right.body
          ) {
            registerFunction(mod, {
              id: `${file.path}::${ownerName}.${propName}`,
              name: propName,
              file,
              node: right,
              params: (right.params as AstNode[] | undefined) || [],
              body: right.body as AstNode,
              line: nodeLine(expr),
              exported,
              isDefaultExport: false,
              ownerObject: ownerName,
            });
          } else if (right?.type === 'NewExpression' && right.callee) {
            mod.rawInstanceBindings.push({
              varName: `this.${propName}`,
              ctorExpr: right.callee as AstNode,
              enclosingOwner: ownerName,
            });
          }
        }
      }
    } else if (stmt.type === 'VariableDeclaration') {
      for (const decl of (stmt.declarations as AstNode[] | undefined) || []) {
        const id = decl.id as AstNode | undefined;
        const init = decl.init as AstNode | undefined;
        if (id?.type === 'Identifier' && typeof id.name === 'string' && init) {
          if (init.type === 'NewExpression' && init.callee) {
            mod.rawInstanceBindings.push({
              varName: id.name,
              ctorExpr: init.callee as AstNode,
              enclosingOwner: ownerName,
            });
          } else if (
            init.type === 'MemberExpression' &&
            !init.computed
          ) {
            mod.rawAliasBindings.push({
              varName: id.name,
              expr: init,
              enclosingOwner: ownerName,
            });
          }
        }
      }
    } else if (stmt.type === 'ReturnStatement') {
      const retArg = stmt.argument as AstNode | undefined;
      if (retArg?.type === 'ObjectExpression') {
        const props = (retArg.properties as AstNode[] | undefined) || [];
        for (const p of props) {
          if (p.type === 'ObjectMethod') {
            const key = (p.key as AstNode | undefined)?.name;
            if (typeof key === 'string' && p.body) {
              registerFunction(mod, {
                id: `${file.path}::${ownerName}.${key}`,
                name: key,
                file,
                node: p,
                params: (p.params as AstNode[] | undefined) || [],
                body: p.body as AstNode,
                line: nodeLine(p),
                exported,
                isDefaultExport: false,
                ownerObject: ownerName,
              });
            }
          } else if (p.type === 'ObjectProperty') {
            const key = (p.key as AstNode | undefined)?.name;
            const val = p.value as AstNode | undefined;
            if (
              typeof key === 'string' &&
              val &&
              (val.type === 'ArrowFunctionExpression' || val.type === 'FunctionExpression') &&
              val.body
            ) {
              registerFunction(mod, {
                id: `${file.path}::${ownerName}.${key}`,
                name: key,
                file,
                node: val,
                params: (val.params as AstNode[] | undefined) || [],
                body: val.body as AstNode,
                line: nodeLine(p),
                exported,
                isDefaultExport: false,
                ownerObject: ownerName,
              });
            }
          }
        }
      }
    }
  }
}

function indexClassMembers(
  file: IngestedFile,
  className: string,
  classNode: AstNode,
  exported: boolean,
  mod: ParsedModule,
): void {
  const classBody = ((classNode.body as AstNode | undefined)?.body as AstNode[] | undefined) || [];
  for (const member of classBody) {
    if (member.type === 'ClassMethod' && (member.key as AstNode | undefined)?.name && member.body) {
      const mName = String((member.key as AstNode).name);
      if (mName === 'constructor') {
        const params = (member.params as AstNode[] | undefined) || [];
        mod.constructorsByOwner.set(className, { params, body: member.body as AstNode });
        // A class that only holds values is a class too.
        if (!mod.methodsByOwner.has(className)) mod.methodsByOwner.set(className, new Map());
        // NestJS-style injection: `constructor(private readonly orders: OrdersService)`
        for (const p of params) {
          const id = p.type === 'TSParameterProperty' ? (p.parameter as AstNode) : undefined;
          const type = ((id?.typeAnnotation as AstNode | undefined)?.typeAnnotation as AstNode | undefined)?.typeName as AstNode | undefined;
          if (id && type?.type === 'Identifier') {
            mod.rawInstanceBindings.push({ varName: `this.${String(id.name)}`, ctorExpr: type, enclosingOwner: className });
          }
        }
        indexConstructorThisMethods(file, className, member.body as AstNode, exported, mod);
      } else {
        registerFunction(mod, {
          id: `${file.path}::${className}.${mName}`,
          name: mName,
          file,
          node: member,
          params: (member.params as AstNode[] | undefined) || [],
          body: member.body as AstNode,
          line: nodeLine(member),
          exported,
          isDefaultExport: false,
          ownerObject: className,
        });
      }
    } else if (
      (member.type === 'ClassProperty' || member.type === 'PropertyDefinition') &&
      (member.key as AstNode | undefined)?.name
    ) {
      const mName = String((member.key as AstNode).name);
      const val = member.value as AstNode | undefined;
      if (
        val &&
        (val.type === 'ArrowFunctionExpression' || val.type === 'FunctionExpression') &&
        val.body
      ) {
        registerFunction(mod, {
          id: `${file.path}::${className}.${mName}`,
          name: mName,
          file,
          node: val,
          params: (val.params as AstNode[] | undefined) || [],
          body: val.body as AstNode,
          line: nodeLine(member),
          exported,
          isDefaultExport: false,
          ownerObject: className,
        });
      } else if (val?.type === 'NewExpression' && val.callee) {
        mod.rawInstanceBindings.push({
          varName: `this.${mName}`,
          ctorExpr: val.callee as AstNode,
          enclosingOwner: className,
        });
      }
    }
  }
  if (exported) {
    mod.exportedOwners.set(className, className);
  }
}

/** Members of an object literal that name or spell out a function: `{ a: fnA, fnB, 'c': (x) => x, d() {} }`. */
function indexObjectMembers(file: IngestedFile, owner: string, obj: AstNode, exported: boolean, mod: ParsedModule): void {
  for (const p of (obj.properties as AstNode[] | undefined) || []) {
    const key = p.computed ? null : (p.key as AstNode | undefined)?.name ?? getStringValue(p.key as AstNode);
    if (typeof key !== 'string' || mod.methodsByOwner.get(owner)?.has(key)) continue;
    const fn = p.type === 'ObjectMethod' ? p : (p.value as AstNode | undefined);
    if (fn?.type === 'Identifier') {
      const named = mod.functionsByName.get(String(fn.name));
      if (!named) continue;
      if (!mod.methodsByOwner.has(owner)) mod.methodsByOwner.set(owner, new Map());
      mod.methodsByOwner.get(owner)!.set(key, named);
    } else if (fn?.body && /^(?:ArrowFunctionExpression|FunctionExpression|ObjectMethod)$/.test(fn.type)) {
      registerFunction(mod, {
        id: `${file.path}::${owner}.${key}`, name: key, file, node: fn, params: (fn.params as AstNode[] | undefined) || [],
        body: fn.body as AstNode, line: nodeLine(p), exported, isDefaultExport: false, ownerObject: owner,
      });
    }
  }
}

function extractFunctionFromDeclarator(
  file: IngestedFile,
  decl: AstNode,
  exported: boolean,
  mod: ParsedModule,
): void {
  const id = decl.id as AstNode | undefined;
  const init = decl.init as AstNode | undefined;
  if (!id || id.type !== 'Identifier' || !init) return;
  const name = String(id.name);

  if (init.type === 'ArrowFunctionExpression' || init.type === 'FunctionExpression') {
    registerFunction(mod, {
      id: `${file.path}::${name}`,
      name,
      file,
      node: init,
      params: (init.params as AstNode[] | undefined) || [],
      body: init.body as AstNode,
      line: nodeLine(decl),
      exported,
      isDefaultExport: false,
    });
    if (init.type === 'FunctionExpression') {
      indexConstructorThisMethods(file, name, init.body as AstNode | undefined, exported, mod);
      if (exported && mod.methodsByOwner.has(name)) {
        mod.exportedOwners.set(name, name);
      }
    }
  } else if (init.type === 'ClassExpression') {
    indexClassMembers(file, name, init, exported, mod);
  } else if (init.type === 'ObjectExpression') {
    const props = (init.properties as AstNode[] | undefined) || [];
    let addedAny = false;
    for (const p of props) {
      if (p.type === 'ObjectMethod') {
        const key = (p.key as AstNode | undefined)?.name;
        if (typeof key === 'string' && p.body) {
          addedAny = true;
          registerFunction(mod, {
            id: `${file.path}::${name}.${key}`,
            name: key,
            file,
            node: p,
            params: (p.params as AstNode[] | undefined) || [],
            body: p.body as AstNode,
            line: nodeLine(p),
            exported,
            isDefaultExport: false,
            ownerObject: name,
          });
        }
      } else if (p.type === 'ObjectProperty') {
        const key = (p.key as AstNode | undefined)?.name;
        const val = p.value as AstNode | undefined;
        if (
          typeof key === 'string' &&
          val &&
          (val.type === 'ArrowFunctionExpression' || val.type === 'FunctionExpression') &&
          val.body
        ) {
          addedAny = true;
          registerFunction(mod, {
            id: `${file.path}::${name}.${key}`,
            name: key,
            file,
            node: val,
            params: (val.params as AstNode[] | undefined) || [],
            body: val.body as AstNode,
            line: nodeLine(p),
            exported,
            isDefaultExport: false,
            ownerObject: name,
          });
        }
      }
    }
    if (addedAny && exported) {
      mod.exportedOwners.set(name, name);
    }
  } else if (init.type === 'NewExpression' && init.callee) {
    mod.rawInstanceBindings.push({
      varName: name,
      ctorExpr: init.callee as AstNode,
    });
    if (exported && (init.callee as AstNode).type === 'Identifier') {
      const ctorName = String((init.callee as AstNode).name);
      if (mod.methodsByOwner.has(ctorName)) {
        mod.exportedOwners.set(name, ctorName);
        for (const m of mod.methodsByOwner.get(ctorName)!.values()) m.exported = true;
      }
    }
  } else if (init.type === 'MemberExpression' && !init.computed) {
    // e.g. `const isLoggedIn = sessionHandler.isLoggedInMiddleware;`
    // (Skip `require('...').X`, which is already handled in require parsing!)
    const obj = init.object as AstNode | undefined;
    const isRequireCall =
      obj?.type === 'CallExpression' && (obj.callee as AstNode | undefined)?.name === 'require';
    if (!isRequireCall) {
      mod.rawAliasBindings.push({
        varName: name,
        expr: init,
      });
    }
  }
}

function tryExtractRequireSpecifier(node: AstNode | undefined): {
  specifier: string;
  memberProperty?: string;
} | null {
  if (!node) return null;
  // Direct `require('./mod')`
  if (
    node.type === 'CallExpression' &&
    (node.callee as AstNode | undefined)?.name === 'require' &&
    Array.isArray(node.arguments) &&
    node.arguments.length >= 1
  ) {
    const spec = getStringValue(node.arguments[0] as AstNode);
    if (spec) return { specifier: spec };
  }
  // Member-access `require('./mod').UserDAO`
  if (
    node.type === 'MemberExpression' &&
    !node.computed &&
    (node.property as AstNode | undefined)?.type === 'Identifier'
  ) {
    const inner = tryExtractRequireSpecifier(node.object as AstNode | undefined);
    if (inner && !inner.memberProperty) {
      return {
        specifier: inner.specifier,
        memberProperty: String((node.property as AstNode).name),
      };
    }
  }
  return null;
}

function collectExpressRoutesFromAst(mod: ParsedModule): void {
  const HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'all']);

  walkAst(mod.ast, (node) => {
    if (node.type !== 'CallExpression') return;
    const callee = node.callee as AstNode | undefined;
    const args = (node.arguments as AstNode[] | undefined) || [];
    if (callee?.type !== 'MemberExpression' || callee.computed) return;

    const method = (getMemberName(callee) || '').toLowerCase();
    const objNode = callee.object as AstNode | undefined;
    const objText = objNode ? nodeText(mod.file.content, objNode).trim() : '';

    // Track router-level `.use(...)` middlewares (skip sub-router mounts like `app.use('/api', billingRouter)`)
    if (method === 'use' && /^(?:app|router|[a-zA-Z_$][a-zA-Z0-9_$]*Router)$/i.test(objText) && args.length >= 1) {
      const hasMountPath = args[0].type === 'StringLiteral';
      for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a.type === 'StringLiteral') continue;
        const aText = nodeText(mod.file.content, a).slice(0, 120).trim();
        // If mounting a sub-router as the final arg (`app.use('/api', invoiceRouter)`), do not treat it as an auth middleware
        if (hasMountPath && i === args.length - 1 && /(?:Router|Routes|App)$/i.test(aText)) {
          continue;
        }
        mod.routerUseMiddlewares.push({
          exprText: aText,
          line: nodeLine(a),
          resolved: null,
          inlineNode:
            a.type === 'ArrowFunctionExpression' || a.type === 'FunctionExpression' ? a : undefined,
          rawNode: a,
          routerObject: objText,
        });
      }
      return;
    }

    if (!HTTP_METHODS.has(method)) return;

    // Pattern A: `app.get('/path', mw1, handler)` or `router.post('/path', [mw1, mw2], handler)`
    if (args.length >= 2) {
      const routePath = getStringValue(args[0]);
      if (
        routePath &&
        routePath.startsWith('/') &&
        /^(?:app|router|[a-zA-Z_$][a-zA-Z0-9_$]*(?:Router|App))$/i.test(objText)
      ) {
        mod.rawExpressRoutes.push({
          method: method as ExpressRouteRecord['method'],
          routePath,
          line: nodeLine(node),
          routerObject: objText,
          argNodes: args.slice(1),
        });
        return;
      }
    }

    // Pattern B: `app.route('/path').get(mw, handler).post(other)`
    let base = objNode;
    while (
      base?.type === 'CallExpression' &&
      (base.callee as AstNode | undefined)?.type === 'MemberExpression' &&
      HTTP_METHODS.has((getMemberName(base.callee as AstNode) || '').toLowerCase())
    ) {
      base = (base.callee as AstNode).object as AstNode | undefined;
    }
    if (
      args.length >= 1 &&
      base?.type === 'CallExpression' &&
      (base.callee as AstNode | undefined)?.type === 'MemberExpression' &&
      getMemberName(base.callee as AstNode) === 'route'
    ) {
      const routeArgs = (base.arguments as AstNode[] | undefined) || [];
      const routePath = routeArgs.length >= 1 ? getStringValue(routeArgs[0]) : null;
      if (routePath && routePath.startsWith('/')) {
        mod.rawExpressRoutes.push({
          method: method as ExpressRouteRecord['method'],
          routePath,
          line: nodeLine(node),
          routerObject: nodeText(mod.file.content, (base.callee as AstNode).object as AstNode).trim(),
          argNodes: args,
        });
      }
    }
  });
}

function resolveExportedFunctionFromModule(
  graph: ProjectTaintGraph,
  mod: ParsedModule,
  exportName: string,
  depth = 0,
  visited = new Set<string>(),
): ResolvedFunctionRef | null {
  if (depth > graph.budget.maxImportDepth) {
    recordBudgetExhaustion(graph.metrics, `Import/re-export depth budget (${graph.budget.maxImportDepth}) exceeded`);
    return null;
  }
  const visitKey = `${mod.file.path}::fn::${exportName}`;
  if (visited.has(visitKey)) return null;
  visited.add(visitKey);

  if (exportName === 'default') {
    if (mod.defaultExport) return { targetMod: mod, fn: mod.defaultExport };
  } else {
    const expFn = mod.exportedFunctions.get(exportName) || mod.functionsByName.get(exportName);
    if (expFn) return { targetMod: mod, fn: expFn };
  }

  for (const re of mod.reExports) {
    if (re.exportedName === exportName || re.exportedName === '*') {
      const targetMod = graph.modulesByPath.get(re.targetFilePath);
      if (!targetMod) continue;
      const nextName = re.exportedName === '*' ? exportName : re.importedName;
      const resolved = resolveExportedFunctionFromModule(graph, targetMod, nextName, depth + 1, visited);
      if (resolved) {
        graph.metrics.reExportsResolved++;
        return resolved;
      }
    }
  }

  return null;
}

export function resolveExportedOwnerFromModule(
  graph: ProjectTaintGraph,
  mod: ParsedModule,
  exportName: string,
  depth = 0,
  visited = new Set<string>(),
): { targetMod: ParsedModule; ownerName: string } | null {
  if (depth > graph.budget.maxImportDepth) {
    recordBudgetExhaustion(graph.metrics, `Import/re-export depth budget (${graph.budget.maxImportDepth}) exceeded`);
    return null;
  }
  const visitKey = `${mod.file.path}::owner::${exportName}`;
  if (visited.has(visitKey)) return null;
  visited.add(visitKey);

  if (exportName === 'default' || exportName === '*') {
    if (mod.defaultExportOwner && mod.methodsByOwner.has(mod.defaultExportOwner)) {
      return { targetMod: mod, ownerName: mod.defaultExportOwner };
    }
    if (exportName === '*' && mod.methodsByOwner.size === 1) {
      const onlyOwner = mod.methodsByOwner.keys().next().value as string;
      return { targetMod: mod, ownerName: onlyOwner };
    }
  } else {
    const mappedOwner = mod.exportedOwners.get(exportName);
    if (mappedOwner && mod.methodsByOwner.has(mappedOwner)) {
      return { targetMod: mod, ownerName: mappedOwner };
    }
    if (mod.methodsByOwner.has(exportName)) {
      return { targetMod: mod, ownerName: exportName };
    }
  }

  for (const re of mod.reExports) {
    if (re.exportedName === exportName || re.exportedName === '*') {
      const targetMod = graph.modulesByPath.get(re.targetFilePath);
      if (!targetMod) continue;
      const nextName = re.exportedName === '*' ? exportName : re.importedName;
      const resolved = resolveExportedOwnerFromModule(graph, targetMod, nextName, depth + 1, visited);
      if (resolved) {
        graph.metrics.reExportsResolved++;
        return resolved;
      }
    }
  }

  return null;
}

function recordBudgetExhaustion(metrics: CrossFileGraphMetrics, reason: string): void {
  if (!metrics.budgetExhaustedReasons.includes(reason)) {
    metrics.budgetExhaustedReasons.push(reason);
  }
}

/** What `new X(...)` runs: the constructor of a class, or a function that fills in `this`. */
export function resolveConstructor(graph: ProjectTaintGraph, callerMod: ParsedModule, callee: AstNode): { mod: ParsedModule; owner: string; params: AstNode[]; body: AstNode } | null {
  const owner = resolveConstructorExpr(graph, callerMod, callee);
  const mod = owner && graph.modulesByPath.get(owner.targetFilePath);
  const ctor = mod && (mod.constructorsByOwner.get(owner.ownerName) ?? mod.functionsByName.get(owner.ownerName));
  if (ctor) return { mod, owner: owner.ownerName, params: ctor.params, body: ctor.body };
  const plain = resolveStaticCallee(graph, callerMod, callee);
  return plain ? { mod: plain.targetMod, owner: plain.fn.name, params: plain.fn.params, body: plain.fn.body } : null;
}

function resolveConstructorExpr(
  graph: ProjectTaintGraph,
  callerMod: ParsedModule,
  ctorExpr: AstNode,
): { targetFilePath: string; ownerName: string } | null {
  if (ctorExpr.type === 'Identifier' && typeof ctorExpr.name === 'string') {
    const name = ctorExpr.name;
    // Local class or constructor function
    if (callerMod.methodsByOwner.has(name)) {
      return { targetFilePath: normalizePath(callerMod.file.path), ownerName: name };
    }
    // Imported class or constructor function
    const imp = callerMod.imports.get(name);
    if (imp) {
      const targetMod = graph.modulesByPath.get(imp.targetFilePath);
      if (!targetMod) return null;
      const resolved = resolveExportedOwnerFromModule(graph, targetMod, imp.importedName);
      if (resolved) {
        return { targetFilePath: normalizePath(resolved.targetMod.file.path), ownerName: resolved.ownerName };
      }
    }
  } else if (
    ctorExpr.type === 'MemberExpression' &&
    !ctorExpr.computed &&
    (ctorExpr.object as AstNode | undefined)?.type === 'Identifier' &&
    (ctorExpr.property as AstNode | undefined)?.type === 'Identifier'
  ) {
    const objName = String((ctorExpr.object as AstNode).name);
    const propName = String((ctorExpr.property as AstNode).name);
    const imp = callerMod.imports.get(objName);
    if (imp) {
      const targetMod = graph.modulesByPath.get(imp.targetFilePath);
      if (!targetMod) return null;
      const resolved = resolveExportedOwnerFromModule(graph, targetMod, propName);
      if (resolved) {
        return { targetFilePath: normalizePath(resolved.targetMod.file.path), ownerName: resolved.ownerName };
      }
    }
  }
  return null;
}

export function buildProjectTaintGraph(
  files: IngestedFile[],
  budgetOverrides?: Partial<CrossFileAnalysisBudget>,
): ProjectTaintGraph {
  const startMs = Date.now();
  const budget: CrossFileAnalysisBudget = {
    ...DEFAULT_CROSS_FILE_BUDGET,
    ...budgetOverrides,
  };

  const metrics: CrossFileGraphMetrics = {
    indexingDurationMs: 0,
    modulesTotalSeen: 0,
    modulesParsed: 0,
    modulesParseFailed: 0,
    modulesSkippedByBudget: 0,
    resolvedLocalImports: 0,
    unresolvedLocalImports: 0,
    unresolvedImportSamples: [],
    functionsIndexed: 0,
    reExportsResolved: 0,
    pathAliasesResolved: 0,
    constructorInstancesResolved: 0,
    expressRoutesIndexed: 0,
    expressRoutesResolved: 0,
    budgetExhaustedReasons: [],
    cancelled: false,
  };

  const modulesByPath = new Map<string, ParsedModule>();
  const knownPaths = new Set<string>();
  const aliasRules = parseTsConfigPathAliases(files);

  const jsTsFiles = files.filter((f) => isJsTsFilePath(f.path));
  metrics.modulesTotalSeen = jsTsFiles.length;
  for (const file of jsTsFiles) {
    knownPaths.add(normalizePath(file.path));
  }

  const recordImportResult = (fromPath: string, spec: string, outcome: ResolvedImportOutcome): string | null => {
    if (outcome.target) {
      metrics.resolvedLocalImports++;
      if (outcome.wasAlias) metrics.pathAliasesResolved++;
      return outcome.target;
    }
    if (outcome.isLocalCandidate) {
      metrics.unresolvedLocalImports++;
      if (metrics.unresolvedImportSamples.length < 10) {
        metrics.unresolvedImportSamples.push(`${fromPath} -> ${spec}`);
      }
    }
    return null;
  };

  // PASS 1: Parse ASTs and collect local symbols, imports, re-exports, exports, raw instances, and Express routes
  for (const file of jsTsFiles) {
    if (budget.abortSignal?.aborted) {
      metrics.cancelled = true;
      recordBudgetExhaustion(metrics, 'Cross-file analysis cancelled via AbortSignal');
      break;
    }
    if (metrics.modulesParsed >= budget.maxModules) {
      metrics.modulesSkippedByBudget = jsTsFiles.length - metrics.modulesParsed;
      recordBudgetExhaustion(
        metrics,
        `Module index budget (${budget.maxModules} modules) exceeded; ${metrics.modulesSkippedByBudget} JS/TS module(s) skipped from cross-file graph`,
      );
      break;
    }
    if (Date.now() - startMs > budget.maxAnalysisMs) {
      metrics.modulesSkippedByBudget = jsTsFiles.length - metrics.modulesParsed;
      recordBudgetExhaustion(
        metrics,
        `Cross-file indexing time budget (${budget.maxAnalysisMs}ms) exceeded; ${metrics.modulesSkippedByBudget} module(s) skipped`,
      );
      break;
    }

    const ast = parseSourceAst(file.content, file.path);
    if (!ast) {
      metrics.modulesParseFailed++;
      continue;
    }
    metrics.modulesParsed++;

    const normPath = normalizePath(file.path);
    const mod: ParsedModule = {
      file,
      ast,
      functionsByName: new Map(),
      methodsByOwner: new Map(),
      constructorsByOwner: new Map(),
      exportedFunctions: new Map(),
      exportedOwners: new Map(),
      imports: new Map(),
      reExports: [],
      rawInstanceBindings: [],
      instanceBindings: new Map(),
      rawAliasBindings: [],
      aliasBindings: new Map(),
      rawExpressRoutes: [],
      routerUseMiddlewares: [],
    };

    const program = ast.program as AstNode | undefined;
    // Server-only modules often wrap everything in `if (typeof window === 'undefined') {...}` or `try {...}`.
    const hoisted = (stmts: AstNode[]): AstNode[] => stmts.flatMap((s) =>
      s.type === 'IfStatement' ? hoisted((s.consequent as AstNode).type === 'BlockStatement' ? ((s.consequent as AstNode).body as AstNode[]) : [s.consequent as AstNode])
        : s.type === 'TryStatement' ? hoisted((s.block as AstNode).body as AstNode[])
          // `module.exports = function (app) { const api = require('./controller'); ... }`
          : s.type === 'ExpressionStatement' && /^module\.exports\s*=\s*(?:async\s*)?(?:function|\()/.test(nodeText(file.content, s)) && ((s.expression as AstNode).right as AstNode).body
            ? [s, ...hoisted((((s.expression as AstNode).right as AstNode).body as AstNode).body as AstNode[] | undefined || [])]
            : [s]);
    const bodyStmts = hoisted((program?.body as AstNode[] | undefined) || []);

    // `const Job = {}` gets its functions later: `Job.remove = async () => {}`
    const plainObjects = new Set([...file.content.matchAll(/(?:^|;)[ \t]*(?:export\s+)?(?:const|let|var)\s+(\w+)(?:\s*:[^=\n]+)?\s*=\s*(?:(?:module\.)?exports\s*=\s*)*\{/gm)].map((m) => m[1]));
    for (const stmt of bodyStmts) {
      // 1. ES Imports: `import { fn } from './service'`, `import svc from '@services/user'`, `import * as svc from './service'`
      if (stmt.type === 'ImportDeclaration') {
        const spec = getStringValue(stmt.source as AstNode);
        if (spec) {
          const outcome = resolveImportPath(normPath, spec, knownPaths, aliasRules);
          const target = recordImportResult(normPath, spec, outcome);
          if (target) {
            const specifiers = (stmt.specifiers as AstNode[] | undefined) || [];
            for (const sp of specifiers) {
              const local = (sp.local as AstNode | undefined)?.name;
              if (typeof local !== 'string') continue;
              if (sp.type === 'ImportSpecifier') {
                const imported =
                  (sp.imported as AstNode | undefined)?.name ||
                  getStringValue(sp.imported as AstNode) ||
                  local;
                mod.imports.set(local, {
                  localName: local,
                  importedName: String(imported),
                  targetFilePath: target,
                });
              } else if (sp.type === 'ImportDefaultSpecifier') {
                mod.imports.set(local, {
                  localName: local,
                  importedName: 'default',
                  targetFilePath: target,
                });
              } else if (sp.type === 'ImportNamespaceSpecifier') {
                mod.imports.set(local, {
                  localName: local,
                  importedName: '*',
                  targetFilePath: target,
                });
              }
            }
          }
        }
      }

      // 2. CommonJS require (`const x = require('./a')`, `const X = require('./a').X`, `const { X } = require('./a')`) + local decls
      if (stmt.type === 'VariableDeclaration') {
        const decls = (stmt.declarations as AstNode[] | undefined) || [];
        for (const decl of decls) {
          const init = decl.init as AstNode | undefined;
          const reqInfo = tryExtractRequireSpecifier(init);
          if (reqInfo) {
            const outcome = resolveImportPath(normPath, reqInfo.specifier, knownPaths, aliasRules);
            const target = recordImportResult(normPath, reqInfo.specifier, outcome);
            if (target) {
              const id = decl.id as AstNode | undefined;
              if (id?.type === 'Identifier' && typeof id.name === 'string') {
                mod.imports.set(id.name, {
                  localName: id.name,
                  importedName: reqInfo.memberProperty || '*',
                  targetFilePath: target,
                });
              } else if (id?.type === 'ObjectPattern' && !reqInfo.memberProperty) {
                const props = (id.properties as AstNode[] | undefined) || [];
                for (const p of props) {
                  if (p.type !== 'ObjectProperty') continue;
                  const keyName = (p.key as AstNode | undefined)?.name;
                  const valName = (p.value as AstNode | undefined)?.name || keyName;
                  if (typeof keyName === 'string' && typeof valName === 'string') {
                    mod.imports.set(valName, {
                      localName: valName,
                      importedName: keyName,
                      targetFilePath: target,
                    });
                  }
                }
              }
            }
          }
          extractFunctionFromDeclarator(file, decl, false, mod);
        }
      }

      // 3. Top-level FunctionDeclaration (also check constructor `this.method = ...`)
      if (stmt.type === 'FunctionDeclaration' && (stmt.id as AstNode | undefined)?.name && stmt.body) {
        const name = String((stmt.id as AstNode).name);
        registerFunction(mod, {
          id: `${file.path}::${name}`,
          name,
          file,
          node: stmt,
          params: (stmt.params as AstNode[] | undefined) || [],
          body: stmt.body as AstNode,
          line: nodeLine(stmt),
          exported: false,
          isDefaultExport: false,
        });
        indexConstructorThisMethods(file, name, stmt.body as AstNode, false, mod);
      }

      // 4. Top-level ClassDeclaration
      if (stmt.type === 'ClassDeclaration' && (stmt.id as AstNode | undefined)?.name) {
        indexClassMembers(file, String((stmt.id as AstNode).name), stmt, false, mod);
      }

      // 5. ES Named Exports + Re-exports (`export { a, b as c } from './x'`)
      if (stmt.type === 'ExportNamedDeclaration') {
        const sourceSpec = stmt.source ? getStringValue(stmt.source as AstNode) : null;
        if (sourceSpec) {
          const outcome = resolveImportPath(normPath, sourceSpec, knownPaths, aliasRules);
          const target = recordImportResult(normPath, sourceSpec, outcome);
          if (target && Array.isArray(stmt.specifiers)) {
            for (const sp of stmt.specifiers as AstNode[]) {
              const localName =
                (sp.local as AstNode | undefined)?.name ||
                getStringValue(sp.local as AstNode);
              const exportedName =
                (sp.exported as AstNode | undefined)?.name ||
                getStringValue(sp.exported as AstNode) ||
                localName;
              if (typeof localName === 'string' && typeof exportedName === 'string') {
                mod.reExports.push({
                  exportedName,
                  importedName: localName,
                  targetFilePath: target,
                });
              }
            }
          }
        } else {
          const decl = stmt.declaration as AstNode | undefined;
          if (decl?.type === 'FunctionDeclaration' && (decl.id as AstNode | undefined)?.name && decl.body) {
            const name = String((decl.id as AstNode).name);
            registerFunction(mod, {
              id: `${file.path}::${name}`,
              name,
              file,
              node: decl,
              params: (decl.params as AstNode[] | undefined) || [],
              body: decl.body as AstNode,
              line: nodeLine(decl),
              exported: true,
              isDefaultExport: false,
            });
            indexConstructorThisMethods(file, name, decl.body as AstNode, true, mod);
            if (mod.methodsByOwner.has(name)) {
              mod.exportedOwners.set(name, name);
            }
          } else if (decl?.type === 'ClassDeclaration' && (decl.id as AstNode | undefined)?.name) {
            indexClassMembers(file, String((decl.id as AstNode).name), decl, true, mod);
          } else if (decl?.type === 'VariableDeclaration') {
            const decls = (decl.declarations as AstNode[] | undefined) || [];
            for (const d of decls) {
              extractFunctionFromDeclarator(file, d, true, mod);
            }
          } else if (Array.isArray(stmt.specifiers)) {
            for (const sp of stmt.specifiers as AstNode[]) {
              const localName = (sp.local as AstNode | undefined)?.name;
              const exportedName = (sp.exported as AstNode | undefined)?.name || localName;
              if (typeof localName === 'string' && typeof exportedName === 'string') {
                const fn = mod.functionsByName.get(localName);
                if (fn) {
                  fn.exported = true;
                  mod.exportedFunctions.set(exportedName, fn);
                }
                if (mod.methodsByOwner.has(localName)) {
                  mod.exportedOwners.set(exportedName, localName);
                  for (const m of mod.methodsByOwner.get(localName)!.values()) m.exported = true;
                }
                // Re-exporting an imported symbol: `import { x } from './a'; export { x as y };`
                const imp = mod.imports.get(localName);
                if (imp) {
                  mod.reExports.push({
                    exportedName,
                    importedName: imp.importedName,
                    targetFilePath: imp.targetFilePath,
                  });
                }
              }
            }
          }
        }
      }

      // 6. ES Star Re-exports (`export * from './x'`)
      if (stmt.type === 'ExportAllDeclaration') {
        const sourceSpec = getStringValue(stmt.source as AstNode);
        if (sourceSpec) {
          const outcome = resolveImportPath(normPath, sourceSpec, knownPaths, aliasRules);
          const target = recordImportResult(normPath, sourceSpec, outcome);
          if (target) {
            mod.reExports.push({
              exportedName: '*',
              importedName: '*',
              targetFilePath: target,
            });
          }
        }
      }

      // 7. ES Default Exports
      if (stmt.type === 'ExportDefaultDeclaration') {
        const decl = stmt.declaration as AstNode | undefined;
        if (
          decl &&
          (decl.type === 'FunctionDeclaration' ||
            decl.type === 'FunctionExpression' ||
            decl.type === 'ArrowFunctionExpression') &&
          decl.body
        ) {
          const name = String((decl.id as AstNode | undefined)?.name || 'default');
          registerFunction(mod, {
            id: `${file.path}::default`,
            name,
            file,
            node: decl,
            params: (decl.params as AstNode[] | undefined) || [],
            body: decl.body as AstNode,
            line: nodeLine(decl),
            exported: true,
            isDefaultExport: true,
          });
          if (decl.type !== 'ArrowFunctionExpression') {
            indexConstructorThisMethods(file, name, decl.body as AstNode, true, mod);
            if (mod.methodsByOwner.has(name)) {
              mod.defaultExportOwner = name;
            }
          }
        } else if (decl?.type === 'ClassDeclaration') {
          const className = String((decl.id as AstNode | undefined)?.name || 'default');
          indexClassMembers(file, className, decl, true, mod);
          mod.defaultExportOwner = className;
        } else if (decl?.type === 'Identifier' && typeof decl.name === 'string') {
          const fn = mod.functionsByName.get(decl.name);
          if (fn) {
            fn.isDefaultExport = true;
            fn.exported = true;
            mod.defaultExport = fn;
          }
          if (mod.methodsByOwner.has(decl.name)) {
            mod.defaultExportOwner = decl.name;
            for (const m of mod.methodsByOwner.get(decl.name)!.values()) m.exported = true;
          }
        } else if (
          decl?.type === 'NewExpression' &&
          (decl.callee as AstNode | undefined)?.type === 'Identifier'
        ) {
          // Singleton export: `export default new UserDAO();`
          const ctorName = String((decl.callee as AstNode).name);
          if (mod.methodsByOwner.has(ctorName)) {
            mod.defaultExportOwner = ctorName;
            for (const m of mod.methodsByOwner.get(ctorName)!.values()) m.exported = true;
          }
        }
      }

      // 8. CommonJS `module.exports = ...` and `exports.foo = ...`
      if (stmt.type === 'ExpressionStatement') {
        const expr = stmt.expression as AstNode | undefined;
        if (expr?.type === 'AssignmentExpression') {
          const leftText = nodeText(file.content, expr.left as AstNode).trim();
          const right = expr.right as AstNode | undefined;
          // `Model.search = function () {}`, `Model.prototype.save = ...`, `Model.prototype = { save() {} }`
          const attached = /^(\w+)(?:\.prototype)?(?:\.(\w+))?$/.exec(leftText);
          if (attached && right && (mod.functionsByName.has(attached[1]) || mod.methodsByOwner.has(attached[1]) || plainObjects.has(attached[1]))) {
            const [, owner, name] = attached;
            if (!name && right.type === 'ObjectExpression' && leftText.endsWith('.prototype')) indexObjectMembers(file, owner, right, false, mod);
            else if (name && right.body && /^(?:Arrow)?FunctionExpression$/.test(right.type)) {
              registerFunction(mod, {
                id: `${file.path}::${owner}.${name}`, name, file, node: right, params: (right.params as AstNode[] | undefined) || [],
                body: right.body as AstNode, line: nodeLine(expr), exported: false, isDefaultExport: false, ownerObject: owner,
              });
            }
          }
          if (leftText === 'module.exports' && right) {
            if (right.type === 'ObjectExpression') {
              for (const p of (right.properties as AstNode[] | undefined) || []) {
                const method = p.type === 'ObjectMethod' && !p.computed ? (p.key as AstNode | undefined)?.name : undefined;
                if (typeof method === 'string' && p.body) {
                  registerFunction(mod, {
                    id: `${file.path}::${method}`, name: method, file, node: p, params: (p.params as AstNode[] | undefined) || [],
                    body: p.body as AstNode, line: nodeLine(p), exported: true, isDefaultExport: false,
                  });
                }
                if (p.type === 'ObjectProperty') {
                  const key = (p.key as AstNode | undefined)?.name;
                  const val = p.value as AstNode | undefined;
                  if (typeof key === 'string' && val) {
                    if (val.type === 'Identifier' && typeof val.name === 'string') {
                      const fn = mod.functionsByName.get(val.name);
                      if (fn) {
                        fn.exported = true;
                        mod.exportedFunctions.set(key, fn);
                      }
                      if (mod.methodsByOwner.has(val.name)) {
                        mod.exportedOwners.set(key, val.name);
                        for (const m of mod.methodsByOwner.get(val.name)!.values()) m.exported = true;
                      }
                    } else if (
                      (val.type === 'ArrowFunctionExpression' || val.type === 'FunctionExpression') &&
                      val.body
                    ) {
                      registerFunction(mod, {
                        id: `${file.path}::${key}`,
                        name: key,
                        file,
                        node: val,
                        params: (val.params as AstNode[] | undefined) || [],
                        body: val.body as AstNode,
                        line: nodeLine(p),
                        exported: true,
                        isDefaultExport: false,
                      });
                    }
                  }
                }
              }
            } else if (right.type === 'Identifier' && typeof right.name === 'string') {
              const fn = mod.functionsByName.get(right.name);
              if (fn) {
                fn.exported = true;
                fn.isDefaultExport = true;
                mod.defaultExport = fn;
              }
              if (mod.methodsByOwner.has(right.name)) {
                mod.defaultExportOwner = right.name;
                for (const m of mod.methodsByOwner.get(right.name)!.values()) m.exported = true;
              }
            } else if (right.type === 'ClassExpression') {
              const className = String((right.id as AstNode | undefined)?.name || 'default');
              indexClassMembers(file, className, right, true, mod);
              mod.defaultExportOwner = className;
            } else if (
              (right.type === 'FunctionExpression' || right.type === 'ArrowFunctionExpression') &&
              right.body
            ) {
              const name = String((right.id as AstNode | undefined)?.name || 'default');
              registerFunction(mod, {
                id: `${file.path}::default`,
                name,
                file,
                node: right,
                params: (right.params as AstNode[] | undefined) || [],
                body: right.body as AstNode,
                line: nodeLine(right),
                exported: true,
                isDefaultExport: true,
              });
              if (right.type === 'FunctionExpression') {
                indexConstructorThisMethods(file, name, right.body as AstNode, true, mod);
                if (mod.methodsByOwner.has(name)) {
                  mod.defaultExportOwner = name;
                }
              }
            } else if (
              right.type === 'NewExpression' &&
              (right.callee as AstNode | undefined)?.type === 'Identifier'
            ) {
              // CommonJS singleton export: `module.exports = new UserDAO();`
              const ctorName = String((right.callee as AstNode).name);
              if (mod.methodsByOwner.has(ctorName)) {
                mod.defaultExportOwner = ctorName;
                for (const m of mod.methodsByOwner.get(ctorName)!.values()) m.exported = true;
              }
            }
          } else if (leftText.startsWith('exports.') || leftText.startsWith('module.exports.')) {
            const exportName = leftText.split('.').pop();
            if (exportName && right) {
              if (right.type === 'Identifier' && typeof right.name === 'string') {
                const fn = mod.functionsByName.get(right.name);
                if (fn) {
                  fn.exported = true;
                  mod.exportedFunctions.set(exportName, fn);
                }
                if (mod.methodsByOwner.has(right.name)) {
                  mod.exportedOwners.set(exportName, right.name);
                  for (const m of mod.methodsByOwner.get(right.name)!.values()) m.exported = true;
                }
              } else if (
                (right.type === 'ArrowFunctionExpression' || right.type === 'FunctionExpression') &&
                right.body
              ) {
                registerFunction(mod, {
                  id: `${file.path}::${exportName}`,
                  name: exportName,
                  file,
                  node: right,
                  params: (right.params as AstNode[] | undefined) || [],
                  body: right.body as AstNode,
                  line: nodeLine(expr),
                  exported: true,
                  isDefaultExport: false,
                });
              }
            }
          }
        }
      }
    }

    // Shallow AST walk for nested functions, classes, `new Ctor(...)` inside factory/route setup functions
    // (e.g., NodeGoat's `module.exports = (app, db) => { const sessionHandler = new SessionHandler(db); ... }`)
    walkAst(ast, (node) => {
      if (
        node.type === 'FunctionDeclaration' &&
        (node.id as AstNode | undefined)?.name &&
        node.body
      ) {
        const fnName = String((node.id as AstNode).name);
        if (!mod.functionsByName.has(fnName)) {
          registerFunction(mod, {
            id: `${file.path}::${fnName}@${nodeLine(node)}`,
            name: fnName,
            file,
            node,
            params: (node.params as AstNode[] | undefined) || [],
            body: node.body as AstNode,
            line: nodeLine(node),
            exported: false,
            isDefaultExport: false,
          });
          indexConstructorThisMethods(file, fnName, node.body as AstNode, false, mod);
        }
      } else if (node.type === 'ClassDeclaration' && (node.id as AstNode | undefined)?.name) {
        const className = String((node.id as AstNode).name);
        if (!mod.methodsByOwner.has(className)) {
          indexClassMembers(file, className, node, false, mod);
        }
      } else if (node.type === 'VariableDeclarator') {
        const id = node.id as AstNode | undefined;
        const init = node.init as AstNode | undefined;
        if (id?.type === 'Identifier' && typeof id.name === 'string' && init) {
          if (init.type === 'NewExpression' && init.callee) {
            if (!mod.rawInstanceBindings.some((b) => b.varName === id.name)) {
              mod.rawInstanceBindings.push({
                varName: id.name,
                ctorExpr: init.callee as AstNode,
              });
            }
          } else if (init.type === 'CallExpression' && init.callee) {
            // Factory function returning an object of methods: `const ctrl = createBillingController(db);`
            const callCallee = init.callee as AstNode;
            const isRequireCall = callCallee.type === 'Identifier' && callCallee.name === 'require';
            if (
              !isRequireCall &&
              (callCallee.type === 'Identifier' || callCallee.type === 'MemberExpression') &&
              !mod.rawInstanceBindings.some((b) => b.varName === id.name)
            ) {
              mod.rawInstanceBindings.push({
                varName: id.name,
                ctorExpr: callCallee,
              });
            }
          } else if (init.type === 'MemberExpression' && !init.computed) {
            const obj = init.object as AstNode | undefined;
            const isReq =
              obj?.type === 'CallExpression' && (obj.callee as AstNode | undefined)?.name === 'require';
            if (!isReq && !mod.rawAliasBindings.some((b) => b.varName === id.name)) {
              mod.rawAliasBindings.push({
                varName: id.name,
                expr: init,
              });
            }
          }
        }
      }
    });

    // Every function is known by now, so tables that only name them can be filled in.
    for (const stmt of bodyStmts) {
      const decl = /^Export(?:Named|Default)Declaration$/.test(stmt.type) ? (stmt.declaration as AstNode | undefined) : stmt;
      const exported = decl !== stmt;
      if (decl?.type === 'VariableDeclaration') {
        for (const d of (decl.declarations as AstNode[]) ?? []) {
          const name = (d.id as AstNode | undefined)?.name;
          if (typeof name !== 'string' || (d.init as AstNode | undefined)?.type !== 'ObjectExpression') continue;
          indexObjectMembers(file, name, d.init as AstNode, exported, mod);
          if (exported && mod.methodsByOwner.has(name)) mod.exportedOwners.set(name, name);
        }
      } else if (stmt.type === 'ExportDefaultDeclaration' && decl?.type === 'ObjectExpression') {
        indexObjectMembers(file, 'default', decl, true, mod);
        if (mod.methodsByOwner.has('default')) mod.defaultExportOwner = 'default';
      }
    }
    // `module.exports = handlers` seen before the table was filled in
    const exportedName = /\bmodule\.exports\s*=\s*([\w$]+)\s*(?:;|\r?\n|$)/.exec(file.content)?.[1] ?? /\bexport\s+default\s+([\w$]+)\s*(?:;|\r?\n|$)/.exec(file.content)?.[1] ?? /\b(\w+)\s*=\s*module\.exports\s*=\s*\{/.exec(file.content)?.[1];
    if (exportedName && !mod.defaultExportOwner && mod.methodsByOwner.has(exportedName)) mod.defaultExportOwner = exportedName;

    collectExpressRoutesFromAst(mod);
    metrics.functionsIndexed += mod.functionsByName.size;
    for (const mMap of mod.methodsByOwner.values()) {
      metrics.functionsIndexed += mMap.size;
    }
    modulesByPath.set(normPath, mod);
  }

  const graph: ProjectTaintGraph = {
    modulesByPath,
    allModules: Array.from(modulesByPath.values()),
    expressRoutes: [],
    budget,
    metrics,
  };

  // PASS 2: Resolve constructor instance bindings, alias bindings, and Express route middleware/handlers
  for (const mod of graph.allModules) {
    if (budget.abortSignal?.aborted) {
      metrics.cancelled = true;
      break;
    }
    for (const rawInst of mod.rawInstanceBindings) {
      const resolved = resolveConstructorExpr(graph, mod, rawInst.ctorExpr);
      if (resolved) {
        mod.instanceBindings.set(rawInst.varName, {
          varName: rawInst.varName,
          targetFilePath: resolved.targetFilePath,
          ownerName: resolved.ownerName,
          enclosingOwner: rawInst.enclosingOwner,
        });
        metrics.constructorInstancesResolved++;
      }
    }
  }

  for (const mod of graph.allModules) {
    if (budget.abortSignal?.aborted) {
      metrics.cancelled = true;
      break;
    }
    for (const rawAlias of mod.rawAliasBindings) {
      const resolved = resolveStaticCallee(graph, mod, rawAlias.expr, rawAlias.enclosingOwner);
      if (resolved) {
        mod.aliasBindings.set(rawAlias.varName, resolved);
      }
    }

    // Resolve router-level `.use(...)` middlewares (inline functions, imported refs, and factory calls)
    for (const mw of mod.routerUseMiddlewares) {
      if (mw.inlineNode) {
        mw.resolved = {
          targetMod: mod,
          fn: {
            id: `${mod.file.path}::inline-mw@${mw.line}`,
            name: 'inlineMiddleware',
            file: mod.file,
            node: mw.inlineNode,
            params: (mw.inlineNode.params as AstNode[] | undefined) || [],
            body: mw.inlineNode.body as AstNode,
            line: mw.line,
            exported: false,
            isDefaultExport: false,
          },
        };
      } else if (mw.rawNode) {
        if (mw.rawNode.type === 'CallExpression') {
          mw.resolved = resolveStaticCallee(graph, mod, mw.rawNode.callee as AstNode | undefined);
        } else {
          mw.resolved = resolveStaticCallee(graph, mod, mw.rawNode);
        }
      }
    }

    // Resolve Express route registrations
    for (const rawRoute of mod.rawExpressRoutes) {
      metrics.expressRoutesIndexed++;
      const flattenedArgs: AstNode[] = [];
      for (const a of rawRoute.argNodes) {
        if (a.type === 'ArrayExpression') {
          for (const el of (a.elements as (AstNode | null)[] | undefined) || []) {
            if (el) flattenedArgs.push(el);
          }
        } else {
          flattenedArgs.push(a);
        }
      }
      if (flattenedArgs.length === 0) continue;

      const resolveRouteArg = (argNode: AstNode, idx: number, isHandler: boolean): ExpressRouteMiddlewareRef => {
        const exprText = nodeText(mod.file.content, argNode).slice(0, 140);
        const line = nodeLine(argNode);

        if (
          (argNode.type === 'ArrowFunctionExpression' || argNode.type === 'FunctionExpression') &&
          argNode.body
        ) {
          return {
            exprText,
            line,
            inlineNode: argNode,
            resolved: {
              targetMod: mod,
              fn: {
                id: `${mod.file.path}::route-${isHandler ? 'handler' : `mw${idx}`}@${line}`,
                name: isHandler ? `${rawRoute.method.toUpperCase()} ${rawRoute.routePath}` : `middleware_${idx}`,
                file: mod.file,
                node: argNode,
                params: (argNode.params as AstNode[] | undefined) || [],
                body: argNode.body as AstNode,
                line,
                exported: false,
                isDefaultExport: false,
              },
            },
          };
        }

        // Handle middleware factory call like `requireRole('admin')` or `authorize('owner')`
        if (argNode.type === 'CallExpression') {
          const factoryResolved = resolveStaticCallee(graph, mod, argNode.callee as AstNode | undefined);
          return {
            exprText,
            line,
            resolved: factoryResolved,
          };
        }

        // Handle identifier or member expression passed by reference (`isLoggedIn`, `allocationsHandler.displayAllocations`)
        const refResolved = resolveStaticCallee(graph, mod, argNode);
        return {
          exprText,
          line,
          resolved: refResolved,
        };
      };

      const middlewareNodes = flattenedArgs.slice(0, -1);
      const handlerNode = flattenedArgs[flattenedArgs.length - 1];

      const middlewares = middlewareNodes.map((mw, idx) => resolveRouteArg(mw, idx, false));
      const handler = resolveRouteArg(handlerNode, middlewareNodes.length, true);
      if (handler.resolved) {
        metrics.expressRoutesResolved++;
      }

      const hasUnresolvedMiddleware = middlewares.some((m) => !m.resolved);

      graph.expressRoutes.push({
        id: `${mod.file.path}:${rawRoute.line}:${rawRoute.method}:${rawRoute.routePath}`,
        method: rawRoute.method,
        routePath: rawRoute.routePath,
        registrationFile: mod.file.path,
        registrationLine: rawRoute.line,
        routerObject: rawRoute.routerObject,
        middlewares,
        handler,
        hasUnresolvedMiddleware,
      });
    }
  }

  metrics.indexingDurationMs = Math.max(0, Date.now() - startMs);
  return graph;
}

/**
 * Statically resolves a CallExpression callee or function reference expression to an IndexedFunction
 * within the same file, local constructor/class instance, alias binding, or statically resolvable
 * local relative/tsconfig-aliased import (including re-exports).
 * Returns null for dynamic dispatch (`handlers[name](x)`) or external `node_modules` packages.
 */
export function resolveStaticCallee(
  graph: ProjectTaintGraph,
  callerMod: ParsedModule,
  callee: AstNode | undefined,
  enclosingOwnerName?: string,
): ResolvedFunctionRef | null {
  if (!callee) return null;

  // Case 1: Direct identifier (`helper(x)`, `isLoggedIn`, imported function)
  if (callee.type === 'Identifier' && typeof callee.name === 'string') {
    const name = callee.name;

    const localFn = callerMod.functionsByName.get(name);
    if (localFn) return { targetMod: callerMod, fn: localFn };

    const aliasRef = callerMod.aliasBindings.get(name);
    if (aliasRef) return aliasRef;

    const imp = callerMod.imports.get(name);
    if (imp) {
      const targetMod = graph.modulesByPath.get(imp.targetFilePath);
      if (!targetMod) return null;
      const targetExportName = imp.importedName === '*' ? 'default' : imp.importedName;
      const resolved = resolveExportedFunctionFromModule(graph, targetMod, targetExportName);
      if (resolved) return resolved;
    }
    return null;
  }

  // Case 2: Non-computed MemberExpression (`service.update(x)`, `userDAO.validateLogin(x)`, `this.foo(x)`, `this.dao.find(x)`)
  if ((callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression') && !callee.computed) {
    const obj = callee.object as AstNode | undefined;
    const prop = callee.property as AstNode | undefined;
    if (prop?.type !== 'Identifier') return null;
    const propName = String(prop.name);

    // Case 2a: `this.method(...)` inside a class or constructor function
    if (obj?.type === 'ThisExpression' && enclosingOwnerName) {
      const ownMethod = callerMod.methodsByOwner.get(enclosingOwnerName)?.get(propName);
      if (ownMethod) return { targetMod: callerMod, fn: ownMethod };
      return null;
    }

    // Case 2b: `this.userDAO.validateLogin(...)`
    if (
      obj?.type === 'MemberExpression' &&
      !obj.computed &&
      (obj.object as AstNode | undefined)?.type === 'ThisExpression' &&
      (obj.property as AstNode | undefined)?.type === 'Identifier'
    ) {
      const instKey = `this.${String((obj.property as AstNode).name)}`;
      const inst = callerMod.instanceBindings.get(instKey);
      if (inst) {
        const targetMod = graph.modulesByPath.get(inst.targetFilePath);
        const method = targetMod?.methodsByOwner.get(inst.ownerName)?.get(propName);
        if (targetMod && method) return { targetMod, fn: method };
      }
      return null;
    }

    // Case 2b': `new Job(x).run()`
    if (obj?.type === 'NewExpression') {
      const owner = resolveConstructorExpr(graph, callerMod, obj.callee as AstNode);
      const targetMod = owner ? graph.modulesByPath.get(owner.targetFilePath) : undefined;
      const method = owner ? targetMod?.methodsByOwner.get(owner.ownerName)?.get(propName) : undefined;
      return targetMod && method ? { targetMod, fn: method } : null;
    }

    if (obj?.type !== 'Identifier') return null;
    const objName = String(obj.name);

    // Case 2c: Local object literal or class static method (`userService.find(...)`)
    const localMethod = callerMod.methodsByOwner.get(objName)?.get(propName);
    if (localMethod) return { targetMod: callerMod, fn: localMethod };

    // Case 2d: Constructor/class instance method (`userDAO.validateLogin(...)`, `allocationsHandler.displayAllocations`)
    const inst = callerMod.instanceBindings.get(objName);
    if (inst) {
      const targetMod = graph.modulesByPath.get(inst.targetFilePath);
      const method = targetMod?.methodsByOwner.get(inst.ownerName)?.get(propName);
      if (targetMod && method) return { targetMod, fn: method };
    }

    // Case 2e: Imported namespace / default object / CommonJS module / re-exported object (`service.update(x)`)
    const imp = callerMod.imports.get(objName);
    if (imp) {
      const targetMod = graph.modulesByPath.get(imp.targetFilePath);
      if (!targetMod) return null;

      // Direct exported function on module (`import * as svc from './svc'; svc.update(x)`)
      if (imp.importedName === '*' || imp.importedName === 'default') {
        const expFn = resolveExportedFunctionFromModule(graph, targetMod, propName);
        if (expFn) return expFn;
      }

      // Named exported object or class (`import { userService } from './svc'; userService.update(x)`)
      const ownerRes = resolveExportedOwnerFromModule(graph, targetMod, imp.importedName);
      if (ownerRes) {
        const method = ownerRes.targetMod.methodsByOwner.get(ownerRes.ownerName)?.get(propName);
        if (method) return { targetMod: ownerRes.targetMod, fn: method };
      }

      // Fallback: exported method on default-exported or exported owner in target module
      for (const [, methods] of targetMod.methodsByOwner.entries()) {
        const m = methods.get(propName);
        if (m && m.exported) return { targetMod, fn: m };
      }
    }
  }

  return null;
}
