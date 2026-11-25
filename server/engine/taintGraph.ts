import type { IngestedFile } from '../../shared/types';
import {
  type AstNode,
  getStringValue,
  nodeLine,
  nodeText,
  parseSourceAst,
  walkAst,
} from './astParser';

const JS_TS_EXTENSIONS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'];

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

export interface ParsedModule {
  file: IngestedFile;
  ast: AstNode;
  functionsByName: Map<string, IndexedFunction>;
  methodsByOwner: Map<string, Map<string, IndexedFunction>>;
  exportedFunctions: Map<string, IndexedFunction>;
  defaultExport?: IndexedFunction;
  imports: Map<string, ImportBinding>;
}

export interface ProjectTaintGraph {
  modulesByPath: Map<string, ParsedModule>;
  allModules: ParsedModule[];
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

function resolveRelativeImportPath(
  fromFilePath: string,
  specifier: string,
  knownPaths: Set<string>,
): string | null {
  // Never resolve node_modules or bare external specifiers
  if (!specifier.startsWith('./') && !specifier.startsWith('../')) {
    return null;
  }
  const dir = directoryOf(fromFilePath);
  const joined = normalizePath(dir ? `${dir}/${specifier}` : specifier);

  if (knownPaths.has(joined)) return joined;
  // Strip .js/.mjs/.cjs extension for TypeScript ESM imports (`import ... from './foo.js'`)
  const withoutJs = joined.replace(/\.(?:js|mjs|cjs)$/i, '');
  for (const ext of JS_TS_EXTENSIONS) {
    if (knownPaths.has(`${joined}${ext}`)) return `${joined}${ext}`;
    if (withoutJs !== joined && knownPaths.has(`${withoutJs}${ext}`)) return `${withoutJs}${ext}`;
  }
  for (const ext of JS_TS_EXTENSIONS) {
    if (knownPaths.has(`${joined}/index${ext}`)) return `${joined}/index${ext}`;
  }
  return null;
}

function registerFunction(
  mod: ParsedModule,
  fn: IndexedFunction,
): void {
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
  if (fn.exported) {
    mod.exportedFunctions.set(fn.name, fn);
  }
  if (fn.isDefaultExport) {
    mod.defaultExport = fn;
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
  } else if (init.type === 'ObjectExpression') {
    const props = (init.properties as AstNode[] | undefined) || [];
    for (const p of props) {
      if (p.type === 'ObjectMethod') {
        const key = (p.key as AstNode | undefined)?.name;
        if (typeof key === 'string' && p.body) {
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
  }
}

export function buildProjectTaintGraph(files: IngestedFile[]): ProjectTaintGraph {
  const modulesByPath = new Map<string, ParsedModule>();
  const knownPaths = new Set<string>();

  for (const file of files) {
    if (isJsTsFilePath(file.path)) {
      knownPaths.add(normalizePath(file.path));
    }
  }

  for (const file of files) {
    if (!isJsTsFilePath(file.path)) continue;
    const ast = parseSourceAst(file.content, file.path);
    if (!ast) continue;

    const normPath = normalizePath(file.path);
    const mod: ParsedModule = {
      file,
      ast,
      functionsByName: new Map(),
      methodsByOwner: new Map(),
      exportedFunctions: new Map(),
      imports: new Map(),
    };

    const program = ast.program as AstNode | undefined;
    const bodyStmts = (program?.body as AstNode[] | undefined) || [];

    for (const stmt of bodyStmts) {
      // ES Imports: import { fn } from './service' | import svc from './service' | import * as svc from './service'
      if (stmt.type === 'ImportDeclaration') {
        const spec = getStringValue(stmt.source as AstNode);
        if (spec) {
          const target = resolveRelativeImportPath(normPath, spec, knownPaths);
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

      // CommonJS require: const { fn } = require('./service') | const svc = require('./service')
      if (stmt.type === 'VariableDeclaration') {
        const decls = (stmt.declarations as AstNode[] | undefined) || [];
        for (const decl of decls) {
          const init = decl.init as AstNode | undefined;
          if (
            init?.type === 'CallExpression' &&
            (init.callee as AstNode | undefined)?.name === 'require' &&
            Array.isArray(init.arguments) &&
            init.arguments.length >= 1
          ) {
            const spec = getStringValue(init.arguments[0] as AstNode);
            if (spec) {
              const target = resolveRelativeImportPath(normPath, spec, knownPaths);
              if (target) {
                const id = decl.id as AstNode | undefined;
                if (id?.type === 'Identifier' && typeof id.name === 'string') {
                  mod.imports.set(id.name, {
                    localName: id.name,
                    importedName: '*',
                    targetFilePath: target,
                  });
                } else if (id?.type === 'ObjectPattern') {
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
          }
          extractFunctionFromDeclarator(file, decl, false, mod);
        }
      }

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
      }

      if (stmt.type === 'ExportNamedDeclaration') {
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
            }
          }
        }
      }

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
        } else if (decl?.type === 'Identifier' && typeof decl.name === 'string') {
          const fn = mod.functionsByName.get(decl.name);
          if (fn) {
            fn.isDefaultExport = true;
            mod.defaultExport = fn;
          }
        }
      }

      // CommonJS module.exports = { fn } or exports.fn = ...
      if (stmt.type === 'ExpressionStatement') {
        const expr = stmt.expression as AstNode | undefined;
        if (expr?.type === 'AssignmentExpression') {
          const leftText = nodeText(file.content, expr.left as AstNode);
          const right = expr.right as AstNode | undefined;
          if (leftText === 'module.exports' && right) {
            if (right.type === 'ObjectExpression') {
              for (const p of (right.properties as AstNode[] | undefined) || []) {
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

    // Also index local helper functions declared inside top-level blocks / classes (shallow, bounded)
    walkAst(ast, (node) => {
      if (node.type === 'ClassDeclaration' && (node.id as AstNode | undefined)?.name) {
        const className = String((node.id as AstNode).name);
        const classBody = ((node.body as AstNode | undefined)?.body as AstNode[] | undefined) || [];
        for (const member of classBody) {
          if (member.type === 'ClassMethod' && (member.key as AstNode | undefined)?.name && member.body) {
            const mName = String((member.key as AstNode).name);
            registerFunction(mod, {
              id: `${file.path}::${className}.${mName}`,
              name: mName,
              file,
              node: member,
              params: (member.params as AstNode[] | undefined) || [],
              body: member.body as AstNode,
              line: nodeLine(member),
              exported: true,
              isDefaultExport: false,
              ownerObject: className,
            });
          }
        }
      }
    });

    modulesByPath.set(normPath, mod);
  }

  return {
    modulesByPath,
    allModules: Array.from(modulesByPath.values()),
  };
}

/**
 * Statically resolves a CallExpression callee to an IndexedFunction within the same file
 * or a statically resolvable local relative import. Returns null for dynamic dispatch
 * (e.g. `handlers[name](x)`) or external `node_modules` packages.
 */
export function resolveStaticCallee(
  graph: ProjectTaintGraph,
  callerMod: ParsedModule,
  callee: AstNode | undefined,
): { targetMod: ParsedModule; fn: IndexedFunction } | null {
  if (!callee) return null;

  // Case 1: Direct identifier call `helper(x)`
  if (callee.type === 'Identifier' && typeof callee.name === 'string') {
    const name = callee.name;
    const localFn = callerMod.functionsByName.get(name);
    if (localFn) return { targetMod: callerMod, fn: localFn };

    const imp = callerMod.imports.get(name);
    if (imp) {
      const targetMod = graph.modulesByPath.get(imp.targetFilePath);
      if (!targetMod) return null;
      if (imp.importedName === 'default') {
        return targetMod.defaultExport ? { targetMod, fn: targetMod.defaultExport } : null;
      }
      const expFn = targetMod.exportedFunctions.get(imp.importedName) || targetMod.functionsByName.get(imp.importedName);
      if (expFn) return { targetMod, fn: expFn };
    }
    return null;
  }

  // Case 2: Member call `service.update(x)` (must be non-computed static property!)
  if (callee.type === 'MemberExpression' && !callee.computed) {
    const obj = callee.object as AstNode | undefined;
    const prop = callee.property as AstNode | undefined;
    if (obj?.type !== 'Identifier' || prop?.type !== 'Identifier') return null;
    const objName = String(obj.name);
    const propName = String(prop.name);

    // Local object literal / class static method
    const localMethod = callerMod.methodsByOwner.get(objName)?.get(propName);
    if (localMethod) return { targetMod: callerMod, fn: localMethod };

    // Imported namespace / default object / CommonJS module: `service.update(x)`
    const imp = callerMod.imports.get(objName);
    if (imp) {
      const targetMod = graph.modulesByPath.get(imp.targetFilePath);
      if (!targetMod) return null;
      const expFn =
        targetMod.exportedFunctions.get(propName) ||
        targetMod.functionsByName.get(propName);
      if (expFn) return { targetMod, fn: expFn };

      // Check object exported by name (`export const userService = { update() {} }`)
      if (imp.importedName !== '*' && imp.importedName !== 'default') {
        const ownerMethod = targetMod.methodsByOwner.get(imp.importedName)?.get(propName);
        if (ownerMethod) return { targetMod, fn: ownerMethod };
      }
      // Or default exported object
      for (const [, methods] of targetMod.methodsByOwner.entries()) {
        const m = methods.get(propName);
        if (m && m.exported) return { targetMod, fn: m };
      }
    }
  }

  return null;
}
