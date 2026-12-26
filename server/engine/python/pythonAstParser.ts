/**
 * Phase 9 — Genuine Python 3 AST Parser (TypeScript Bridge & AST Utilities).
 *
 * Executes `pyAstBridge.py` in isolated mode (`-I`) using the local Python 3 interpreter
 * (supports Linux/macOS `python3`/`python` and Windows `py -3`/`python`/`python3`).
 * Never imports, compiles, or executes scanned application code.
 * Gracefully degrades to `unavailable` if no Python 3.8+ runtime is installed.
 */

import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { IngestedFile } from '../../../shared/types';

// ── Python AST Node Type Definitions ────────────────────────────────────────

export interface PyAstBase {
  _type: string;
  lineno?: number;
  col_offset?: number;
  end_lineno?: number;
  end_col_offset?: number;
  [key: string]: unknown;
}

export interface PyModule extends PyAstBase {
  _type: 'Module';
  body: PyAstNode[];
}

export interface PyArg extends PyAstBase {
  _type: 'arg';
  arg: string;
  annotation?: PyAstNode | null;
}

export interface PyArguments extends PyAstBase {
  _type: 'arguments';
  posonlyargs?: PyArg[];
  args: PyArg[];
  vararg?: PyArg | null;
  kwonlyargs?: PyArg[];
  kw_defaults?: (PyAstNode | null)[];
  kwarg?: PyArg | null;
  defaults?: PyAstNode[];
}

export interface PyFunctionDef extends PyAstBase {
  _type: 'FunctionDef' | 'AsyncFunctionDef';
  name: string;
  args: PyArguments;
  body: PyAstNode[];
  decorator_list: PyAstNode[];
  returns?: PyAstNode | null;
}

export interface PyClassDef extends PyAstBase {
  _type: 'ClassDef';
  name: string;
  bases: PyAstNode[];
  keywords: PyKeyword[];
  body: PyAstNode[];
  decorator_list: PyAstNode[];
}

export interface PyAlias extends PyAstBase {
  _type: 'alias';
  name: string;
  asname?: string | null;
}

export interface PyImport extends PyAstBase {
  _type: 'Import';
  names: PyAlias[];
}

export interface PyImportFrom extends PyAstBase {
  _type: 'ImportFrom';
  module?: string | null;
  names: PyAlias[];
  level: number;
}

export interface PyKeyword extends PyAstBase {
  _type: 'keyword';
  arg?: string | null;
  value: PyAstNode;
}

export interface PyCall extends PyAstBase {
  _type: 'Call';
  func: PyAstNode;
  args: PyAstNode[];
  keywords: PyKeyword[];
}

export interface PyName extends PyAstBase {
  _type: 'Name';
  id: string;
}

export interface PyAttribute extends PyAstBase {
  _type: 'Attribute';
  value: PyAstNode;
  attr: string;
}

export interface PySubscript extends PyAstBase {
  _type: 'Subscript';
  value: PyAstNode;
  slice: PyAstNode;
}

export interface PyConstant extends PyAstBase {
  _type: 'Constant';
  value: unknown;
}

export interface PyJoinedStr extends PyAstBase {
  _type: 'JoinedStr';
  values: PyAstNode[];
}

export interface PyFormattedValue extends PyAstBase {
  _type: 'FormattedValue';
  value: PyAstNode;
  conversion?: number;
  format_spec?: PyAstNode | null;
}

export interface PyBinOp extends PyAstBase {
  _type: 'BinOp';
  left: PyAstNode;
  op: string;
  right: PyAstNode;
}

export interface PyBoolOp extends PyAstBase {
  _type: 'BoolOp';
  op: string;
  values: PyAstNode[];
}

export interface PyUnaryOp extends PyAstBase {
  _type: 'UnaryOp';
  op: string;
  operand: PyAstNode;
}

export interface PyCompare extends PyAstBase {
  _type: 'Compare';
  left: PyAstNode;
  ops: string[];
  comparators: PyAstNode[];
}

export interface PyAssign extends PyAstBase {
  _type: 'Assign';
  targets: PyAstNode[];
  value: PyAstNode;
}

export interface PyAnnAssign extends PyAstBase {
  _type: 'AnnAssign';
  target: PyAstNode;
  annotation: PyAstNode;
  value?: PyAstNode | null;
}

export interface PyAugAssign extends PyAstBase {
  _type: 'AugAssign';
  target: PyAstNode;
  op: string;
  value: PyAstNode;
}

export interface PyNamedExpr extends PyAstBase {
  _type: 'NamedExpr';
  target: PyName;
  value: PyAstNode;
}

export interface PyReturn extends PyAstBase {
  _type: 'Return';
  value?: PyAstNode | null;
}

export interface PyExprStmt extends PyAstBase {
  _type: 'Expr';
  value: PyAstNode;
}

export interface PyIf extends PyAstBase {
  _type: 'If';
  test: PyAstNode;
  body: PyAstNode[];
  orelse: PyAstNode[];
}

export interface PyIfExp extends PyAstBase {
  _type: 'IfExp';
  test: PyAstNode;
  body: PyAstNode;
  orelse: PyAstNode;
}

export interface PyFor extends PyAstBase {
  _type: 'For' | 'AsyncFor';
  target: PyAstNode;
  iter: PyAstNode;
  body: PyAstNode[];
  orelse: PyAstNode[];
}

export interface PyWhile extends PyAstBase {
  _type: 'While';
  test: PyAstNode;
  body: PyAstNode[];
  orelse: PyAstNode[];
}

export interface PyWithItem extends PyAstBase {
  _type: 'withitem';
  context_expr: PyAstNode;
  optional_vars?: PyAstNode | null;
}

export interface PyWith extends PyAstBase {
  _type: 'With' | 'AsyncWith';
  items: PyWithItem[];
  body: PyAstNode[];
}

export interface PyExceptHandler extends PyAstBase {
  _type: 'ExceptHandler';
  type?: PyAstNode | null;
  name?: string | null;
  body: PyAstNode[];
}

export interface PyTry extends PyAstBase {
  _type: 'Try' | 'TryStar';
  body: PyAstNode[];
  handlers: PyExceptHandler[];
  orelse: PyAstNode[];
  finalbody: PyAstNode[];
}

export interface PyMatchCase extends PyAstBase {
  _type: 'match_case';
  pattern: PyAstNode;
  guard?: PyAstNode | null;
  body: PyAstNode[];
}

export interface PyMatch extends PyAstBase {
  _type: 'Match';
  subject: PyAstNode;
  cases: PyMatchCase[];
}

export interface PyLambda extends PyAstBase {
  _type: 'Lambda';
  args: PyArguments;
  body: PyAstNode;
}

export interface PyAwait extends PyAstBase {
  _type: 'Await';
  value: PyAstNode;
}

export interface PyDict extends PyAstBase {
  _type: 'Dict';
  keys: (PyAstNode | null)[];
  values: PyAstNode[];
}

export interface PyListOrTuple extends PyAstBase {
  _type: 'List' | 'Tuple' | 'Set';
  elts: PyAstNode[];
}

export interface PyComprehension extends PyAstBase {
  _type: 'comprehension';
  target: PyAstNode;
  iter: PyAstNode;
  ifs: PyAstNode[];
}

export interface PyListComp extends PyAstBase {
  _type: 'ListComp' | 'SetComp' | 'GeneratorExp';
  elt: PyAstNode;
  generators: PyComprehension[];
}

export interface PyDictComp extends PyAstBase {
  _type: 'DictComp';
  key: PyAstNode;
  value: PyAstNode;
  generators: PyComprehension[];
}

export interface PyStarred extends PyAstBase {
  _type: 'Starred';
  value: PyAstNode;
}

export interface PyRaise extends PyAstBase {
  _type: 'Raise';
  exc?: PyAstNode | null;
}

export type PyAstNode =
  | PyModule
  | PyFunctionDef
  | PyClassDef
  | PyImport
  | PyImportFrom
  | PyCall
  | PyName
  | PyAttribute
  | PySubscript
  | PyConstant
  | PyJoinedStr
  | PyFormattedValue
  | PyBinOp
  | PyBoolOp
  | PyUnaryOp
  | PyCompare
  | PyAssign
  | PyAnnAssign
  | PyAugAssign
  | PyNamedExpr
  | PyReturn
  | PyExprStmt
  | PyIf
  | PyIfExp
  | PyFor
  | PyWhile
  | PyWith
  | PyTry
  | PyMatch
  | PyLambda
  | PyAwait
  | PyDict
  | PyListOrTuple
  | PyListComp
  | PyDictComp
  | PyStarred
  | PyRaise
  | PyAstBase;

// ── Parser Runtime & Result Types ───────────────────────────────────────────

export interface PythonRuntimeInfo {
  available: boolean;
  command: string;
  prefixArgs: string[];
  version?: string;
  versionTuple?: [number, number, number];
  reason?: string;
}

export interface ParsedPythonFile {
  path: string;
  content: string;
  lines: string[];
  /** The lines with every view's request named `request`, for rules that match text; absent when nothing was renamed. */
  code?: string[];
  ok: boolean;
  ast?: PyModule;
  depthTruncated?: boolean;
  /** Some unparseable lines were blanked so the rest of the file could be analyzed. */
  recovered?: boolean;
  error?: {
    type: string;
    message: string;
    line: number;
    column: number;
  };
}

export interface PythonParseBatchResult {
  runtime: PythonRuntimeInfo;
  parsedFiles: ParsedPythonFile[];
  parseDurationMs: number;
}

const MAX_FILES_PER_BATCH = 100;
const MAX_BYTES_PER_BATCH = 6 * 1024 * 1024;
const MAX_BRIDGE_STDOUT_BYTES = 32 * 1024 * 1024;
const BATCH_TIMEOUT_MS = 30_000;

let cachedRuntime: PythonRuntimeInfo | null = null;
let activePythonWorkers = 0;

export function getActivePythonWorkerCount(): number {
  return activePythonWorkers;
}

function resolveBridgeScriptPath(): string {
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.join(currentDir, 'pyAstBridge.py'),
    path.resolve(currentDir, '../server/engine/python/pyAstBridge.py'),
    path.resolve(process.cwd(), 'server/engine/python/pyAstBridge.py'),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return candidates[candidates.length - 1];
}

function probeCandidate(cmd: string, prefixArgs: string[], timeout: number): Promise<PythonRuntimeInfo | 'slow' | null> {
  return new Promise((resolve) => {
    execFile(
      cmd,
      [...prefixArgs, '-I', '-c', 'import ast, json, sys; print(json.dumps(list(sys.version_info[:3])))'],
      { timeout, windowsHide: true },
      (err, stdout) => {
        if (err) {
          resolve(err.killed ? 'slow' : null);
          return;
        }
        try {
          const parsed = JSON.parse(stdout.trim());
          if (
            Array.isArray(parsed) &&
            parsed.length >= 3 &&
            typeof parsed[0] === 'number' &&
            parsed[0] === 3 &&
            parsed[1] >= 8
          ) {
            const tuple: [number, number, number] = [parsed[0], parsed[1], parsed[2]];
            resolve({
              available: true,
              command: cmd,
              prefixArgs,
              version: `${tuple[0]}.${tuple[1]}.${tuple[2]}`,
              versionTuple: tuple,
            });
            return;
          }
          resolve(null);
        } catch {
          resolve(null);
        }
      },
    );
  });
}

export async function detectPythonRuntime(forceRefresh = false, timeoutMs = 15_000): Promise<PythonRuntimeInfo> {
  if (cachedRuntime && !forceRefresh) {
    return cachedRuntime;
  }

  const candidates: { cmd: string; args: string[] }[] =
    process.platform === 'win32'
      ? [
          { cmd: 'py', args: ['-3'] },
          { cmd: 'python', args: [] },
          { cmd: 'python3', args: [] },
        ]
      : [
          { cmd: 'python3', args: [] },
          { cmd: 'python', args: [] },
        ];

  let slow = false;
  for (const c of candidates) {
    const info = await probeCandidate(c.cmd, c.args, timeoutMs);
    if (info === 'slow') slow = true;
    else if (info) {
      cachedRuntime = info;
      return info;
    }
  }

  // A busy computer is not one without Python: ask again at the next scan.
  if (slow) return { available: false, command: '', prefixArgs: [], reason: `Python did not start within ${timeoutMs / 1000} seconds; the computer may be overloaded. Scan again.` };

  cachedRuntime = {
    available: false,
    command: '',
    prefixArgs: [],
    reason: 'No Python 3.8+ interpreter found on PATH (tried python3, python, py -3).',
  };
  return cachedRuntime;
}

interface RawBridgeResponse {
  pythonVersion?: string;
  versionTuple?: [number, number, number];
  results: {
    path: string;
    ok: boolean;
    ast?: PyModule;
    depthTruncated?: boolean;
    recovered?: boolean;
    error?: { type: string; message: string; line: number; column: number };
  }[];
}

function runBridgeBatch(
  runtime: PythonRuntimeInfo,
  bridgePath: string,
  batch: IngestedFile[],
  signal?: AbortSignal,
): Promise<RawBridgeResponse> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error('Python AST parsing aborted'));
      return;
    }

    const child = spawn(runtime.command, [...runtime.prefixArgs, '-I', bridgePath], {
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
    });
    activePythonWorkers++;

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let stdoutBytes = 0;
    let settled = false;

    const releaseWorker = () => {
      activePythonWorkers = Math.max(0, activePythonWorkers - 1);
    };

    const terminateChildTree = () => {
      if (process.platform === 'win32' && child.pid) {
        try {
          execFile('taskkill', ['/PID', String(child.pid), '/T', '/F'], {
            windowsHide: true,
            timeout: 3000,
          }, () => {
            // Best-effort process-tree termination on Windows (handles py.exe -> python.exe)
          });
        } catch {
          // Fall through to direct kill
        }
      }
      try {
        child.kill('SIGKILL');
      } catch {
        // Process may already have exited
      }
    };

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        releaseWorker();
        terminateChildTree();
        reject(new Error(`Python AST bridge timed out after ${BATCH_TIMEOUT_MS}ms`));
      }
    }, BATCH_TIMEOUT_MS);

    const onAbort = () => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        releaseWorker();
        terminateChildTree();
        reject(new Error('Python AST parsing aborted'));
      }
    };
    signal?.addEventListener('abort', onAbort, { once: true });

    child.stdout.on('data', (chunk: Buffer) => {
      stdoutBytes += chunk.byteLength;
      if (stdoutBytes > MAX_BRIDGE_STDOUT_BYTES) {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          signal?.removeEventListener('abort', onAbort);
          releaseWorker();
          terminateChildTree();
          reject(new Error('Python AST bridge output exceeded 32 MB memory safety ceiling.'));
        }
        return;
      }
      stdoutChunks.push(chunk);
    });
    child.stderr.on('data', (chunk: Buffer) => {
      if (stderrChunks.length < 16) {
        stderrChunks.push(chunk);
      }
    });

    child.on('error', (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener('abort', onAbort);
        releaseWorker();
        reject(err);
      }
    });

    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      releaseWorker();

      const stdout = Buffer.concat(stdoutChunks).toString('utf8');
      const stderr = Buffer.concat(stderrChunks).toString('utf8');

      if (code !== 0) {
        reject(new Error(`Python AST bridge exited with code ${code}: ${stderr.slice(0, 400)}`));
        return;
      }

      try {
        const parsed = JSON.parse(stdout) as RawBridgeResponse;
        resolve(parsed);
      } catch (err) {
        reject(new Error(`Failed to decode Python AST bridge output: ${(err as Error).message}`));
      }
    });

    const payload = JSON.stringify({
      files: batch.map((f) => ({ path: f.path, content: f.content })),
    });
    child.stdin.on('error', () => {
      // Ignore EPIPE if process exited early; handled in close/error handler
    });
    child.stdin.end(payload, 'utf8');
  });
}

const DJANGO_READ = /^(?:POST|GET|FILES|COOKIES|META)$/;
const WEB_MODULE = /^(?:django|rest_framework|fastapi|starlette|aiohttp|sanic|quart|litestar)(?:\.|$)/;

/**
 * `def total(response): response.POST["n"]`: a view may call its request anything. What a parameter is read for (or its
 * type) tells, so it is renamed in the tree, once, for every rule. Positions and the file's own text stay as written.
 */
function nameRequests(ast: PyModule, lines: string[]): string[] | undefined {
  const types = new Set<string>();
  walkPyAst(ast, (n) => {
    if (n._type !== 'ImportFrom' || !WEB_MODULE.test((n as PyImportFrom).module ?? '')) return;
    for (const a of (n as PyImportFrom).names) {
      if (/^(?:Http|HTTP)?Request$/.test(a.name)) types.add(a.asname || a.name);
      if (a.name === 'web') types.add(`${a.asname || a.name}.Request`);
    }
  });
  let code: string[] | undefined;
  walkPyAst(ast, (fn) => {
    if (fn._type !== 'FunctionDef' && fn._type !== 'AsyncFunctionDef') return;
    const { args } = fn as PyFunctionDef;
    const params = [...(args.posonlyargs ?? []), ...args.args].filter((a) => !/^(?:self|cls)$/.test(a.arg));
    const typed = [...params, ...(args.kwonlyargs ?? [])].find((a) => types.has(getDottedName(a.annotation) ?? ''))?.arg;
    let name = typed;
    let taken = false;
    walkPyAst(fn, (n) => {
      if (n._type === 'Attribute' && !name && DJANGO_READ.test((n as PyAttribute).attr) && params[0] && getDottedName((n as PyAttribute).value) === params[0].arg) name = params[0].arg;
      if ((n._type === 'Name' && (n as PyName).id === 'request') || (n._type === 'arg' && (n as PyArg).arg === 'request')) taken = true;
    });
    if (!name || taken) return;
    walkPyAst(fn, (n) => {
      if (n._type === 'Name' && (n as PyName).id === name) (n as PyName).id = 'request';
      if (n._type === 'arg' && (n as PyArg).arg === name) (n as PyArg).arg = 'request';
    });
    code ??= [...lines];
    const word = new RegExp(`(?<![\\w.'"/-])${name}(?![\\w'"/-])`, 'g');
    for (let i = (fn.lineno ?? 1) - 1; i < Math.min(fn.end_lineno ?? 0, code.length); i++) code[i] = code[i].replace(word, 'request');
    return;
  });
  return code;
}

/** For rules that read code as text. */
export const codeLines = (parsed: ParsedPythonFile): string[] => parsed.code ?? parsed.lines;

export async function parsePythonFiles(
  files: IngestedFile[],
  signal?: AbortSignal,
): Promise<PythonParseBatchResult> {
  const start = Date.now();
  const runtime = await detectPythonRuntime();

  if (!runtime.available || files.length === 0) {
    return {
      runtime,
      parsedFiles: [],
      parseDurationMs: Date.now() - start,
    };
  }

  const bridgePath = resolveBridgeScriptPath();
  if (!fs.existsSync(bridgePath)) {
    return {
      runtime: {
        ...runtime,
        available: false,
        reason: `Python AST bridge script missing at ${bridgePath}`,
      },
      parsedFiles: [],
      parseDurationMs: Date.now() - start,
    };
  }

  const fileMap = new Map<string, IngestedFile>();
  for (const f of files) {
    fileMap.set(f.path, f);
  }

  // Partition into bounded batches
  const batches: IngestedFile[][] = [];
  let current: IngestedFile[] = [];
  let currentBytes = 0;

  for (const f of files) {
    const size = Buffer.byteLength(f.content, 'utf8');
    if (
      current.length > 0 &&
      (current.length >= MAX_FILES_PER_BATCH || currentBytes + size > MAX_BYTES_PER_BATCH)
    ) {
      batches.push(current);
      current = [];
      currentBytes = 0;
    }
    current.push(f);
    currentBytes += size;
  }
  if (current.length > 0) batches.push(current);

  const parsedFiles: ParsedPythonFile[] = [];

  for (const batch of batches) {
    if (signal?.aborted) {
      throw new Error('Python AST parsing aborted');
    }
    try {
      const response = await runBridgeBatch(runtime, bridgePath, batch, signal);
      for (const item of response.results) {
        const orig = fileMap.get(item.path);
        const content = orig?.content ?? '';
        const lines = content.split(/\r?\n/);
        parsedFiles.push({
          path: item.path,
          content,
          lines,
          code: item.ok && item.ast ? nameRequests(item.ast, lines) : undefined,
          ok: item.ok,
          ast: item.ast,
          depthTruncated: item.depthTruncated,
          recovered: item.recovered,
          error: item.error,
        });
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg.includes('aborted')) throw err;
      // Record per-file parse failure for this batch without crashing the scan
      for (const f of batch) {
        parsedFiles.push({
          path: f.path,
          content: f.content,
          lines: f.content.split(/\r?\n/),
          ok: false,
          error: {
            type: 'BridgeError',
            message: msg,
            line: 1,
            column: 0,
          },
        });
      }
    }
  }

  return {
    runtime,
    parsedFiles,
    parseDurationMs: Date.now() - start,
  };
}

// ── Python AST Traversal & Expression Helper Utilities ──────────────────────

export function isPyNode(value: unknown): value is PyAstNode {
  return typeof value === 'object' && value !== null && typeof (value as PyAstBase)._type === 'string';
}

export function getAttributeChain(node: PyAstNode | null | undefined): string[] | null {
  if (!node) return null;
  if (node._type === 'Name') {
    return [(node as PyName).id];
  }
  if (node._type === 'Attribute') {
    const attr = node as PyAttribute;
    const base = getAttributeChain(attr.value);
    if (!base) return null;
    return [...base, attr.attr];
  }
  if (node._type === 'Call') {
    // Allow chains like request.get_json().get('x') -> ['request', 'get_json()', 'get']
    const call = node as PyCall;
    const base = getAttributeChain(call.func);
    if (!base) return null;
    const copy = [...base];
    copy[copy.length - 1] = `${copy[copy.length - 1]}()`;
    return copy;
  }
  return null;
}

export function getDottedName(node: PyAstNode | null | undefined): string | null {
  const chain = getAttributeChain(node);
  return chain ? chain.join('.') : null;
}

export function extractConstString(node: PyAstNode | null | undefined): string | null {
  if (!node) return null;
  if (node._type === 'Constant' && typeof (node as PyConstant).value === 'string') {
    return (node as PyConstant).value as string;
  }
  if (node._type === 'JoinedStr') {
    const js = node as PyJoinedStr;
    if (js.values.every((v) => v._type === 'Constant' && typeof (v as PyConstant).value === 'string')) {
      return js.values.map((v) => (v as PyConstant).value as string).join('');
    }
  }
  return null;
}

export function extractConstBool(node: PyAstNode | null | undefined): boolean | null {
  if (!node) return null;
  if (node._type === 'Constant' && typeof (node as PyConstant).value === 'boolean') {
    return (node as PyConstant).value as boolean;
  }
  return null;
}

export function extractConstNumber(node: PyAstNode | null | undefined): number | null {
  if (!node) return null;
  if (node._type === 'Constant' && typeof (node as PyConstant).value === 'number') {
    return (node as PyConstant).value as number;
  }
  return null;
}

export function getKeywordArg(call: PyCall, argName: string): PyAstNode | undefined {
  for (const kw of call.keywords || []) {
    if (kw.arg === argName) return kw.value;
  }
  return undefined;
}

export function extractAllArgNames(args: PyArguments): string[] {
  const names: string[] = [];
  for (const a of args.posonlyargs || []) names.push(a.arg);
  for (const a of args.args || []) names.push(a.arg);
  if (args.vararg) names.push(args.vararg.arg);
  for (const a of args.kwonlyargs || []) names.push(a.arg);
  if (args.kwarg) names.push(args.kwarg.arg);
  return names;
}

export function extractTargetIdentifiers(target: PyAstNode | null | undefined): string[] {
  if (!target) return [];
  if (target._type === 'Name') return [(target as PyName).id];
  if (target._type === 'Attribute') {
    const dotted = getDottedName(target);
    return dotted ? [dotted] : [];
  }
  if (target._type === 'Subscript') {
    const sub = target as PySubscript;
    const base = getDottedName(sub.value);
    const key = extractConstString(sub.slice);
    if (base && key) return [`${base}[${key}]`, base];
    return base ? [base] : [];
  }
  if (target._type === 'Tuple' || target._type === 'List') {
    const out: string[] = [];
    for (const el of (target as PyListOrTuple).elts || []) {
      out.push(...extractTargetIdentifiers(el));
    }
    return out;
  }
  if (target._type === 'Starred') {
    return extractTargetIdentifiers((target as PyStarred).value);
  }
  return [];
}

export function walkPyAst(
  node: PyAstNode | null | undefined,
  visitor: (n: PyAstNode, parent: PyAstNode | null) => boolean | void,
  parent: PyAstNode | null = null,
): void {
  if (!node || !isPyNode(node)) return;
  const cont = visitor(node, parent);
  if (cont === false) return;

  for (const key of Object.keys(node)) {
    if (key === '_type' || key === 'lineno' || key === 'col_offset' || key === 'end_lineno' || key === 'end_col_offset') {
      continue;
    }
    const val = node[key];
    if (Array.isArray(val)) {
      for (const item of val) {
        if (isPyNode(item)) {
          walkPyAst(item, visitor, node);
        }
      }
    } else if (isPyNode(val)) {
      walkPyAst(val, visitor, node);
    }
  }
}

export function getPySnippet(lines: string[], line?: number): string {
  if (!line || line < 1 || line > lines.length) return '';
  return (lines[line - 1] || '').trim().slice(0, 220);
}
