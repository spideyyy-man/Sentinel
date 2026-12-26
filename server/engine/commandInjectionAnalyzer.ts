import type { Confidence, Severity, VerificationStatus } from '../../shared/types';
import {
  type AstNode,
  getMemberName,
  getStringValue,
  nodeText,
  walkAst,
} from './astParser';

export type ChildProcessApiKind =
  | 'exec'
  | 'execSync'
  | 'spawn'
  | 'spawnSync'
  | 'execFile'
  | 'execFileSync';

export interface ChildProcessApiBinding {
  api: ChildProcessApiKind;
  displayName: string;
  isPromisified: boolean;
}

export interface ModuleChildProcessBindings {
  hasChildProcessImport: boolean;
  /** Local identifier -> resolved child_process API (handles renamed imports, aliases, promisify) */
  directAliases: Map<string, ChildProcessApiBinding>;
  /** Local namespace identifier (e.g. `cp`, `childProcess`, `child_process`) */
  namespaceAliases: Set<string>;
  /** Local `promisify` identifiers imported from `util` / `node:util` */
  promisifyAliases: Set<string>;
  /** Local `util` namespace identifiers */
  utilNamespaces: Set<string>;
}

const CHILD_PROCESS_APIS = new Set<ChildProcessApiKind>([
  'exec',
  'execSync',
  'spawn',
  'spawnSync',
  'execFile',
  'execFileSync',
]);

const CHILD_PROCESS_MODULE_RE = /^(?:node:)?child_process$/;
const UTIL_MODULE_RE = /^(?:node:)?util$/;

const NON_CP_EXEC_RECEIVER_RE =
  /(?:reg|regex|regexp|pattern|match|matcher|re$|db|sql|sqlite|pool|client|conn|stmt|statement|query|cursor|mongoose|model|mongo|redis|pipeline|multi|tx|trx|knex|prisma|sequelize)/i;

const SHELL_INTERPRETER_BINARIES = new Set([
  'sh',
  '/bin/sh',
  '/usr/bin/sh',
  'bash',
  '/bin/bash',
  '/usr/bin/bash',
  'zsh',
  '/bin/zsh',
  'dash',
  '/bin/dash',
  'ksh',
  'csh',
  'tcsh',
  'cmd',
  'cmd.exe',
  'powershell',
  'powershell.exe',
  'pwsh',
  'pwsh.exe',
]);

const SHELL_EXEC_FLAGS = new Set([
  '-c',
  '-lc',
  '-ic',
  '-xc',
  '/c',
  '/k',
  '-command',
  '-encodedcommand',
  '-enc',
]);

export function unwrapTsExpr(node: AstNode | null | undefined): AstNode | undefined {
  let cur = node ?? undefined;
  while (
    cur &&
    (cur.type === 'TSAsExpression' ||
      cur.type === 'TSTypeAssertion' ||
      cur.type === 'TSNonNullExpression' ||
      cur.type === 'TSSatisfiesExpression' ||
      cur.type === 'ParenthesizedExpression')
  ) {
    cur = cur.expression as AstNode | undefined;
  }
  return cur;
}

function asChildProcessApi(name: string | null | undefined): ChildProcessApiKind | null {
  if (!name) return null;
  return CHILD_PROCESS_APIS.has(name as ChildProcessApiKind)
    ? (name as ChildProcessApiKind)
    : null;
}

function extractRequireSpecifier(init: AstNode | undefined): {
  specifier: string;
  memberProperty?: string;
} | null {
  const unwrapped = unwrapTsExpr(init);
  if (!unwrapped) return null;
  if (
    unwrapped.type === 'CallExpression' &&
    (unwrapped.callee as AstNode | undefined)?.type === 'Identifier' &&
    (unwrapped.callee as AstNode).name === 'require' &&
    Array.isArray(unwrapped.arguments) &&
    unwrapped.arguments.length >= 1
  ) {
    const spec = getStringValue(unwrapped.arguments[0] as AstNode);
    if (spec) return { specifier: spec };
  }
  if (unwrapped.type === 'MemberExpression' && !unwrapped.computed) {
    const obj = unwrapTsExpr(unwrapped.object as AstNode | undefined);
    if (
      obj?.type === 'CallExpression' &&
      (obj.callee as AstNode | undefined)?.type === 'Identifier' &&
      (obj.callee as AstNode).name === 'require' &&
      Array.isArray(obj.arguments) &&
      obj.arguments.length >= 1
    ) {
      const spec = getStringValue(obj.arguments[0] as AstNode);
      const memberProperty = getMemberName(unwrapped);
      if (spec && memberProperty) return { specifier: spec, memberProperty };
    }
  }
  return null;
}

function resolveBindingFromExpr(
  expr: AstNode | undefined,
  code: string,
  bindings: ModuleChildProcessBindings,
  localAliases?: Map<string, ChildProcessApiBinding>,
): ChildProcessApiBinding | null {
  const node = unwrapTsExpr(expr);
  if (!node) return null;

  // Direct identifier: `exec`, `runShell`, `execAsync`
  if (node.type === 'Identifier' && typeof node.name === 'string') {
    if (localAliases?.has(node.name)) return localAliases.get(node.name)!;
    if (bindings.directAliases.has(node.name)) return bindings.directAliases.get(node.name)!;
    return null;
  }

  // Member expression: `cp.exec`, `childProcess.execFile`, `require('child_process').exec`
  if (node.type === 'MemberExpression' || node.type === 'OptionalMemberExpression') {
    const prop = getMemberName(node);
    const api = asChildProcessApi(prop);
    if (!api) return null;

    const obj = unwrapTsExpr(node.object as AstNode | undefined);
    if (!obj) return null;

    // `require('child_process').exec`
    const req = extractRequireSpecifier(obj);
    if (req && CHILD_PROCESS_MODULE_RE.test(req.specifier)) {
      return { api, displayName: `child_process.${api}`, isPromisified: false };
    }

    if (obj.type === 'Identifier' && typeof obj.name === 'string') {
      if (bindings.namespaceAliases.has(obj.name)) {
        return { api, displayName: `${obj.name}.${api}`, isPromisified: false };
      }
      if (/^(?:cp|child_?process|childProcess|childProc)$/i.test(obj.name)) {
        return { api, displayName: `${obj.name}.${api}`, isPromisified: false };
      }
    }
    return null;
  }

  // `util.promisify(exec)` / `promisify(cp.execFile)`
  if (node.type === 'CallExpression') {
    const callee = unwrapTsExpr(node.callee as AstNode | undefined);
    const args = (node.arguments as AstNode[] | undefined) || [];
    if (args.length >= 1 && callee) {
      let isPromisifyCall = false;
      if (callee.type === 'Identifier' && typeof callee.name === 'string') {
        isPromisifyCall = bindings.promisifyAliases.has(callee.name) || callee.name === 'promisify';
      } else if (
        (callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression') &&
        getMemberName(callee) === 'promisify'
      ) {
        const obj = unwrapTsExpr(callee.object as AstNode | undefined);
        const objText = obj ? nodeText(code, obj).trim() : '';
        isPromisifyCall =
          (obj?.type === 'Identifier' && bindings.utilNamespaces.has(String(obj.name))) ||
          /^util$/i.test(objText);
      }

      if (isPromisifyCall) {
        const inner = resolveBindingFromExpr(args[0], code, bindings, localAliases);
        if (inner) {
          return {
            api: inner.api,
            displayName: `promisify(${inner.displayName})`,
            isPromisified: true,
          };
        }
      }
    }
  }

  return null;
}

/**
 * Extracts all `child_process` imports, renamed bindings, namespace aliases, and `util.promisify(...)` wrappers
 * declared in a parsed JS/TS module.
 */
export function extractChildProcessBindings(ast: AstNode, code: string): ModuleChildProcessBindings {
  const bindings: ModuleChildProcessBindings = {
    hasChildProcessImport: false,
    directAliases: new Map(),
    namespaceAliases: new Set(),
    promisifyAliases: new Set(),
    utilNamespaces: new Set(),
  };

  const program = ast.program as AstNode | undefined;
  const body = (program?.body as AstNode[] | undefined) || [];

  // Pass 1: Collect imports & requires
  for (const stmt of body) {
    if (stmt.type === 'ImportDeclaration') {
      const source = getStringValue(stmt.source as AstNode);
      if (!source) continue;
      const specifiers = (stmt.specifiers as AstNode[] | undefined) || [];

      if (CHILD_PROCESS_MODULE_RE.test(source)) {
        bindings.hasChildProcessImport = true;
        for (const sp of specifiers) {
          const local = (sp.local as AstNode | undefined)?.name;
          if (typeof local !== 'string') continue;
          if (sp.type === 'ImportSpecifier') {
            const imported = String(
              (sp.imported as AstNode | undefined)?.name ||
                getStringValue(sp.imported as AstNode) ||
                local,
            );
            const api = asChildProcessApi(imported);
            if (api) {
              bindings.directAliases.set(local, {
                api,
                displayName: local === api ? api : `${local} (${api})`,
                isPromisified: false,
              });
            }
          } else if (sp.type === 'ImportDefaultSpecifier' || sp.type === 'ImportNamespaceSpecifier') {
            bindings.namespaceAliases.add(local);
          }
        }
      } else if (UTIL_MODULE_RE.test(source)) {
        for (const sp of specifiers) {
          const local = (sp.local as AstNode | undefined)?.name;
          if (typeof local !== 'string') continue;
          if (sp.type === 'ImportSpecifier') {
            const imported = String(
              (sp.imported as AstNode | undefined)?.name ||
                getStringValue(sp.imported as AstNode) ||
                local,
            );
            if (imported === 'promisify') bindings.promisifyAliases.add(local);
          } else if (sp.type === 'ImportDefaultSpecifier' || sp.type === 'ImportNamespaceSpecifier') {
            bindings.utilNamespaces.add(local);
          }
        }
      }
    }
  }

  // Pass 2: Walk variable declarations for CJS requires, aliases, and `promisify(exec)` wrappers
  walkAst(ast, (node) => {
    // `private run = promisify(exec)` and `this.run = promisify(exec)`
    const field = node.type === 'ClassProperty' ? node.key as AstNode
      : node.type === 'AssignmentExpression' && (node.left as AstNode).type === 'MemberExpression' && ((node.left as AstNode).object as AstNode).type === 'ThisExpression' ? (node.left as AstNode).property as AstNode : undefined;
    const held = field?.type === 'Identifier' ? resolveBindingFromExpr((node.value ?? node.right) as AstNode, code, bindings) : null;
    if (held) bindings.directAliases.set(`this.${field!.name}`, held);
    if (node.type !== 'VariableDeclarator') return;
    const id = node.id as AstNode | undefined;
    const init = node.init as AstNode | undefined;
    if (!id || !init) return;

    const req = extractRequireSpecifier(init);
    if (req) {
      if (CHILD_PROCESS_MODULE_RE.test(req.specifier)) {
        bindings.hasChildProcessImport = true;
        if (id.type === 'Identifier' && typeof id.name === 'string') {
          if (req.memberProperty) {
            const api = asChildProcessApi(req.memberProperty);
            if (api) {
              bindings.directAliases.set(id.name, {
                api,
                displayName: id.name === api ? api : `${id.name} (${api})`,
                isPromisified: false,
              });
            }
          } else {
            bindings.namespaceAliases.add(id.name);
          }
        } else if (id.type === 'ObjectPattern' && !req.memberProperty) {
          for (const p of (id.properties as AstNode[] | undefined) || []) {
            if (p.type !== 'ObjectProperty') continue;
            const keyName = String((p.key as AstNode | undefined)?.name || getStringValue(p.key as AstNode) || '');
            const valName = String((p.value as AstNode | undefined)?.name || keyName);
            const api = asChildProcessApi(keyName);
            if (api && valName) {
              bindings.directAliases.set(valName, {
                api,
                displayName: valName === api ? api : `${valName} (${api})`,
                isPromisified: false,
              });
            }
          }
        }
        return;
      }

      if (UTIL_MODULE_RE.test(req.specifier)) {
        if (id.type === 'Identifier' && typeof id.name === 'string') {
          if (req.memberProperty === 'promisify') {
            bindings.promisifyAliases.add(id.name);
          } else if (!req.memberProperty) {
            bindings.utilNamespaces.add(id.name);
          }
        } else if (id.type === 'ObjectPattern' && !req.memberProperty) {
          for (const p of (id.properties as AstNode[] | undefined) || []) {
            if (p.type !== 'ObjectProperty') continue;
            const keyName = String((p.key as AstNode | undefined)?.name || '');
            const valName = String((p.value as AstNode | undefined)?.name || keyName);
            if (keyName === 'promisify' && valName) {
              bindings.promisifyAliases.add(valName);
            }
          }
        }
        return;
      }
    }

    // Track `const execAsync = promisify(exec)` / `const run = cp.exec` / `const { exec: runCmd } = cp`
    if (id.type === 'Identifier' && typeof id.name === 'string') {
      const resolved = resolveBindingFromExpr(init, code, bindings);
      if (resolved) {
        bindings.directAliases.set(id.name, {
          api: resolved.api,
          displayName: resolved.isPromisified ? `${id.name} [promisify(${resolved.api})]` : `${id.name} (${resolved.api})`,
          isPromisified: resolved.isPromisified,
        });
      }
    } else if (id.type === 'ObjectPattern') {
      const unwrappedInit = unwrapTsExpr(init);
      if (
        unwrappedInit?.type === 'Identifier' &&
        typeof unwrappedInit.name === 'string' &&
        bindings.namespaceAliases.has(unwrappedInit.name)
      ) {
        for (const p of (id.properties as AstNode[] | undefined) || []) {
          if (p.type !== 'ObjectProperty') continue;
          const keyName = String((p.key as AstNode | undefined)?.name || '');
          const valName = String((p.value as AstNode | undefined)?.name || keyName);
          const api = asChildProcessApi(keyName);
          if (api && valName) {
            bindings.directAliases.set(valName, {
              api,
              displayName: valName === api ? api : `${valName} (${api})`,
              isPromisified: false,
            });
          }
        }
      }
    }
  });

  return bindings;
}

/**
 * Tracks a local alias declared inside a function scope (e.g. `const run = util.promisify(cp.exec)`).
 */
export function recordLocalChildProcessAlias(
  id: AstNode | undefined,
  init: AstNode | undefined,
  code: string,
  modBindings: ModuleChildProcessBindings,
  localAliases: Map<string, ChildProcessApiBinding>,
): void {
  if (!id || !init) return;
  if (id.type === 'Identifier' && typeof id.name === 'string') {
    const resolved = resolveBindingFromExpr(init, code, modBindings, localAliases);
    if (resolved) {
      localAliases.set(id.name, {
        api: resolved.api,
        displayName: resolved.isPromisified ? `${id.name} [promisify(${resolved.api})]` : `${id.name} (${resolved.api})`,
        isPromisified: resolved.isPromisified,
      });
    }
  }
}

/**
 * Resolves a CallExpression callee to a Node.js `child_process` API while avoiding
 * false matches on `RegExp.prototype.exec()` or database `.exec()`.
 */
export function resolveChildProcessCall(
  callee: AstNode | undefined,
  code: string,
  modBindings: ModuleChildProcessBindings,
  localAliases: Map<string, ChildProcessApiBinding>,
): ChildProcessApiBinding | null {
  const node = unwrapTsExpr(callee);
  if (!node) return null;

  // 1. Exact tracked binding (imported, renamed, aliased, or promisified)
  const exact = resolveBindingFromExpr(node, code, modBindings, localAliases);
  if (exact) return exact;
  const field = modBindings.directAliases.get(nodeText(code, node));
  if (field) return field;

  // 2. Bare identifier fallback (e.g., synthetic snippets or injected globals calling `execSync(...)`)
  if (node.type === 'Identifier' && typeof node.name === 'string') {
    const api = asChildProcessApi(node.name);
    if (api) {
      // If the module doesn't import child_process at all, allow bare `execSync`/`spawn`/`spawnSync`/`execFile`/`execFileSync`,
      // and allow bare `exec` (not a member call on a regex!).
      return { api, displayName: api, isPromisified: false };
    }
    return null;
  }

  // 3. Member call fallback (e.g., `childProcess.exec(...)` where `childProcess` was injected as a parameter)
  if (node.type === 'MemberExpression' || node.type === 'OptionalMemberExpression') {
    const prop = getMemberName(node);
    const api = asChildProcessApi(prop);
    if (!api) return null;

    const obj = unwrapTsExpr(node.object as AstNode | undefined);
    if (!obj) return null;
    if (obj.type === 'RegExpLiteral') return null;

    const objText = nodeText(code, obj).trim();
    if (NON_CP_EXEC_RECEIVER_RE.test(objText)) return null;

    if (
      /^(?:cp|child_?process|childProcess|childProc|proc|processRunner)$/i.test(objText) ||
      (modBindings.hasChildProcessImport && api !== 'exec')
    ) {
      return { api, displayName: `${objText}.${api}`, isPromisified: false };
    }
  }

  return null;
}

export interface ShellOptionState {
  mode: 'true' | 'false' | 'dynamic' | 'omitted';
  shellValue?: string;
  rawSnippet?: string;
}

/**
 * Inspects the options object argument of `spawn`/`spawnSync`/`execFile`/`execFileSync`
 * to determine whether shell invocation is explicitly enabled, disabled, dynamic, or omitted.
 */
export function inspectShellOption(args: AstNode[], code: string): ShellOptionState {
  // Options object can be arg[1] (when args array is omitted) or arg[2] (standard `(file, args, options)`)
  for (let i = 1; i < args.length; i++) {
    const arg = unwrapTsExpr(args[i]);
    if (!arg || arg.type !== 'ObjectExpression') continue;
    for (const prop of (arg.properties as AstNode[] | undefined) || []) {
      if (prop.type !== 'ObjectProperty') continue;
      const key = String((prop.key as AstNode | undefined)?.name || getStringValue(prop.key as AstNode) || '');
      if (key !== 'shell') continue;

      const val = unwrapTsExpr(prop.value as AstNode | undefined);
      const rawSnippet = nodeText(code, prop).slice(0, 80);
      if (!val) return { mode: 'dynamic', rawSnippet };

      if (val.type === 'BooleanLiteral') {
        return {
          mode: val.value ? 'true' : 'false',
          shellValue: String(val.value),
          rawSnippet,
        };
      }
      const strVal = getStringValue(val);
      if (strVal !== null) {
        return {
          mode: strVal.trim().length > 0 ? 'true' : 'false',
          shellValue: strVal,
          rawSnippet,
        };
      }
      const staticBool = evalStaticBooleanCondition(val);
      if (staticBool !== null) {
        return {
          mode: staticBool ? 'true' : 'false',
          shellValue: String(staticBool),
          rawSnippet,
        };
      }
      return { mode: 'dynamic', rawSnippet };
    }
  }
  return { mode: 'omitted' };
}

/**
 * Checks whether the executable argument in `spawn`/`execFile` invokes an OS shell interpreter directly
 * (e.g., `spawn('sh', ['-c', userCmd])` or `execFile('/bin/bash', ['-c', cmd])`).
 */
export function isShellInterpreterBinary(
  cmdArg: AstNode | undefined,
  code: string,
): { isShell: boolean; binaryName?: string } {
  const node = unwrapTsExpr(cmdArg);
  if (!node) return { isShell: false };

  const literal = getStringValue(node);
  if (literal) {
    const normalized = literal.trim().toLowerCase();
    const base = normalized.split(/[\\/]/).pop() || normalized;
    if (SHELL_INTERPRETER_BINARIES.has(normalized) || SHELL_INTERPRETER_BINARIES.has(base)) {
      return { isShell: true, binaryName: literal.trim() };
    }
    return { isShell: false };
  }

  const txt = nodeText(code, node).trim();
  if (/^process\.env\.(?:SHELL|COMSPEC)$/i.test(txt)) {
    return { isShell: true, binaryName: txt };
  }

  return { isShell: false };
}

/**
 * Checks whether an args array passed to a shell binary contains a command-string flag (`-c`, `/c`, `-Command`, etc.).
 */
export function hasShellCommandExecutionFlag(argsArrayNode: AstNode | undefined, code: string): boolean {
  const node = unwrapTsExpr(argsArrayNode);
  if (!node || node.type !== 'ArrayExpression') return false;
  for (const el of (node.elements as (AstNode | null)[] | undefined) || []) {
    if (!el) continue;
    const str = getStringValue(el);
    if (str && SHELL_EXEC_FLAGS.has(str.trim().toLowerCase())) {
      return true;
    }
    const raw = nodeText(code, el).trim().toLowerCase();
    if (raw === "'-c'" || raw === '"-c"' || raw === "'/c'" || raw === '"/c"') {
      return true;
    }
  }
  return false;
}

/**
 * Returns true ONLY for anchored allowlist regular expressions that restrict a string
 * strictly to shell-safe characters (alphanumerics, `.`, `_`, `-`, `/`, `:`, `@`, `+`)
 * with no shell metacharacters, whitespace, wildcards (`.`), or negated character classes (`[^...]`).
 */
export function isStrictCmdSafeRegex(pattern: string): boolean {
  if (!pattern || !pattern.startsWith('^') || !pattern.endsWith('$')) return false;
  const inner = pattern.slice(1, -1);
  if (!inner || inner.length > 160) return false;

  // Reject wildcards, whitespace classes, negated classes, backreferences, or shell metacharacters
  if (/(?<!\\)\.(?!\])/.test(inner)) {
    // Allow escaped \. or dot inside [...] character classes, reject unescaped wildcard . outside [...]
    let inClass = false;
    for (let i = 0; i < inner.length; i++) {
      const ch = inner[i];
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === '[') {
        inClass = true;
        if (inner[i + 1] === '^') return false; // Negated class can match shell metacharacters!
      } else if (ch === ']') {
        inClass = false;
      } else if (!inClass && ch === '.') {
        return false; // Wildcard dot outside character class
      }
    }
  }

  if (/\[\^/.test(inner)) return false;
  if (/\\s|\\S|\\W|\\D/.test(inner)) return false;
  if (/[;&|`$<>\\n\\r\s]/.test(inner.replace(/\\[dDwW._/:-]/g, ''))) {
    // Verify no shell metacharacters appear literally inside the pattern (allow | only if simple literal enum!)
    const isSimpleLiteralEnum = /^\(?[a-zA-Z0-9._/@:-]+(?:\|[a-zA-Z0-9._/@:-]+)+\)?$/.test(inner);
    if (!isSimpleLiteralEnum) {
      return false;
    }
  }

  // Must match a clean safe-character allowlist expression (anchored char class, \w/\d, or fixed literal alternation)
  const safeToken =
    /^(?:(?:\[[a-zA-Z0-9._/\\:@-]+\]|\\[wd]|\\\.|[a-zA-Z0-9._/@:-])(?:[+*?]|\{\d+,?\d*\})?)+$/;
  const safeEnum = /^\(?[a-zA-Z0-9._/@:-]+(?:\|[a-zA-Z0-9._/@:-]+)+\)?$/;
  return safeToken.test(inner) || safeEnum.test(inner);
}

/**
 * Evaluates statically constant boolean/comparison conditions (`false`, `true`, `0`, `1`, `'a' === 'b'`, `!true`, etc.).
 * Returns `null` for any runtime-dependent expression.
 */
export function evalStaticBooleanCondition(node: AstNode | null | undefined): boolean | null {
  const n = unwrapTsExpr(node);
  if (!n) return null;

  if (n.type === 'BooleanLiteral') return Boolean(n.value);
  if (n.type === 'NumericLiteral') return Number(n.value) !== 0;
  if (n.type === 'StringLiteral') return String(n.value).length > 0;
  if (n.type === 'NullLiteral') return false;
  if (n.type === 'Identifier' && n.name === 'undefined') return false;

  if (n.type === 'UnaryExpression' && n.operator === '!') {
    const inner = evalStaticBooleanCondition(n.argument as AstNode | undefined);
    return inner === null ? null : !inner;
  }

  if (n.type === 'LogicalExpression') {
    const left = evalStaticBooleanCondition(n.left as AstNode | undefined);
    const right = evalStaticBooleanCondition(n.right as AstNode | undefined);
    if (n.operator === '&&') {
      if (left === false) return false;
      if (left === true) return right;
      if (right === false) return false;
      return null;
    }
    if (n.operator === '||') {
      if (left === true) return true;
      if (left === false) return right;
      if (right === true) return true;
      return null;
    }
  }

  if (
    n.type === 'BinaryExpression' &&
    (n.operator === '===' || n.operator === '!==' || n.operator === '==' || n.operator === '!=')
  ) {
    const leftVal = getStaticPrimitiveValue(n.left as AstNode | undefined);
    const rightVal = getStaticPrimitiveValue(n.right as AstNode | undefined);
    if (leftVal.known && rightVal.known) {
      const eq =
        n.operator === '===' || n.operator === '!=='
          ? leftVal.value === rightVal.value
          : leftVal.value == rightVal.value;
      return n.operator === '!=' || n.operator === '!==' ? !eq : eq;
    }
  }

  return null;
}

function getStaticPrimitiveValue(
  node: AstNode | null | undefined,
): { known: true; value: string | number | boolean | null | undefined } | { known: false } {
  const n = unwrapTsExpr(node);
  if (!n) return { known: false };
  if (n.type === 'StringLiteral') return { known: true, value: String(n.value) };
  if (n.type === 'NumericLiteral') return { known: true, value: Number(n.value) };
  if (n.type === 'BooleanLiteral') return { known: true, value: Boolean(n.value) };
  if (n.type === 'NullLiteral') return { known: true, value: null };
  if (n.type === 'Identifier' && n.name === 'undefined') return { known: true, value: undefined };
  return { known: false };
}

export interface CommandRiskAssessment {
  vulnerable: boolean;
  severity: Severity;
  confidence: Confidence;
  verificationStatus: VerificationStatus;
  reasonCode:
    | 'shell-exec-tainted-command'
    | 'shell-true-tainted-command-or-arg'
    | 'shell-interpreter-dash-c'
    | 'untrusted-executable'
    | 'dynamic-shell-option-tainted-arg'
    | 'safe-arg-array';
  constructionEvidence: string;
  remediationHint: string;
}

/**
 * Classifies command execution risk using Node.js `child_process` execution semantics:
 * - `exec`/`execSync`: always invokes a shell (`/bin/sh -c` / `cmd.exe /c`) -> Critical if tainted.
 * - `spawn`/`spawnSync`/`execFile`/`execFileSync`:
 *   1) Untrusted executable (`args[0]` tainted) -> Critical (arbitrary binary execution).
 *   2) `{ shell: true | '/bin/sh' }` + tainted `args[0]` OR tainted element in `args[1]` -> Critical (shell interpolation).
 *   3) Fixed shell interpreter (`sh`/`bash`/`cmd`/`powershell`) + `-c`/`/c` + tainted arg -> Critical (explicit shell command string).
 *   4) Dynamic `{ shell: someVar }` + tainted arg -> Medium / Needs Review (cannot prove shell disabled).
 *   5) Fixed non-shell executable + argument array + `shell: false` or omitted -> SAFE (no shell interpolation).
 */
export function classifyCommandExecutionRisk(params: {
  api: ChildProcessApiKind;
  displayName: string;
  shellOption: ShellOptionState;
  executableTainted: boolean;
  argTainted: boolean;
  isShellBinary: boolean;
  shellBinaryName?: string;
  hasShellExecFlag: boolean;
  taintCertainty: 'definite' | 'potential';
}): CommandRiskAssessment {
  const {
    api,
    displayName,
    shellOption,
    executableTainted,
    argTainted,
    isShellBinary,
    shellBinaryName,
    hasShellExecFlag,
    taintCertainty,
  } = params;

  const isExecFamily = api === 'exec' || api === 'execSync';

  if (isExecFamily) {
    if (!executableTainted) {
      return {
        vulnerable: false,
        severity: 'Low',
        confidence: 'Low',
        verificationStatus: 'Needs Review',
        reasonCode: 'safe-arg-array',
        constructionEvidence: 'Command string is not attacker-controlled.',
        remediationHint: '',
      };
    }
    return {
      vulnerable: true,
      severity: 'Critical',
      confidence: 'High',
      verificationStatus: 'Strong Evidence',
      reasonCode: 'shell-exec-tainted-command',
      constructionEvidence:
        taintCertainty === 'potential'
          ? `Branch-dependent untrusted input constructs the shell command string passed to \`${displayName}()\`, which always executes via an OS shell.`
          : `Untrusted input constructs the shell command string passed to \`${displayName}()\`, which always executes via an OS shell.`,
      remediationHint:
        'Replace `exec()`/`execSync()` with `execFile()` or `spawn()` using a fixed executable path, an explicit argument array, `shell: false`, and strict input allowlisting.',
    };
  }

  // `spawn`, `spawnSync`, `execFile`, `execFileSync`
  if (executableTainted) {
    return {
      vulnerable: true,
      severity: 'Critical',
      confidence: 'High',
      verificationStatus: 'Strong Evidence',
      reasonCode: 'untrusted-executable',
      constructionEvidence: `Attacker-controlled value selects the executable passed as the first argument to \`${displayName}()\`.`,
      remediationHint:
        'Map user intent to a strict static allowlist of permitted executable names/paths instead of passing untrusted input as the executable.',
    };
  }

  if (argTainted && shellOption.mode === 'true') {
    return {
      vulnerable: true,
      severity: 'Critical',
      confidence: 'High',
      verificationStatus: 'Strong Evidence',
      reasonCode: 'shell-true-tainted-command-or-arg',
      constructionEvidence: `\`${displayName}()\` is invoked with \`${shellOption.rawSnippet || 'shell: true'}\`, causing untrusted arguments to be concatenated and interpreted by an OS shell.`,
      remediationHint:
        'Remove `shell: true` (set `shell: false`), pass user arguments as discrete elements in the `args` array, and validate arguments against a strict allowlist.',
    };
  }

  if (argTainted && isShellBinary && hasShellExecFlag) {
    return {
      vulnerable: true,
      severity: 'Critical',
      confidence: 'High',
      verificationStatus: 'Strong Evidence',
      reasonCode: 'shell-interpreter-dash-c',
      constructionEvidence: `\`${displayName}()\` invokes shell interpreter \`${shellBinaryName || 'sh'}\` with a command-execution flag (\`-c\`/\`/c\`) and untrusted input.`,
      remediationHint:
        'Invoke the target binary directly via `execFile()`/`spawn()` with an argument array instead of spawning a shell interpreter with `-c`.',
    };
  }

  if (argTainted && shellOption.mode === 'dynamic') {
    return {
      vulnerable: true,
      severity: 'High',
      confidence: 'Medium',
      verificationStatus: 'Needs Review',
      reasonCode: 'dynamic-shell-option-tainted-arg',
      constructionEvidence: `\`${displayName}()\` receives untrusted arguments with a dynamic \`shell\` option (\`${shellOption.rawSnippet || 'shell: <dynamic>'}\`); static analysis cannot prove shell execution is disabled.`,
      remediationHint:
        'Hardcode `shell: false` in the options object and validate user-supplied arguments against a strict allowlist.',
    };
  }

  return {
    vulnerable: false,
    severity: 'Low',
    confidence: 'Low',
    verificationStatus: 'Needs Review',
    reasonCode: 'safe-arg-array',
    constructionEvidence: `\`${displayName}()\` invokes a fixed executable with separated arguments and shell execution disabled.`,
    remediationHint: '',
  };
}
