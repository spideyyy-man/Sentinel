/**
 * Phase 11 — Contextual Security Configuration & Relationship Analysis Engine.
 *
 * Performs environment-aware, cross-file security configuration analysis for:
 *  - Python (Django, Flask, FastAPI, Starlette)
 *  - JavaScript / TypeScript (Node.js, Express)
 */

import { performance } from 'node:perf_hooks';
import type {
  CodeEvidenceLocation,
  Confidence,
  ConfigEnvironmentKind,
  ConfigurationCoverageSummary,
  EngineExecutionRecord,
  IngestedFile,
  ScanMode,
  SecurityConfigContextMetadata,
  SecurityHeaderState,
  VerificationStatus,
} from '../../shared/types';
import {
  type AstNode,
  getMemberName,
  getStringValue,
  nodeLine,
  nodeText,
  parseSourceAst,
  walkAst,
} from './astParser';
import { buildCodeEvidence } from './evidenceHelper';
import { docstringLines } from './hardcodedCredentials';
import { isNotShipped } from './filePurpose';
import type { RawDetection } from './layer1ConfigSecrets';
import { getRulePerspectives } from './threatMappingRegistry';

const MAX_CONFIG_FILES = 200;
const REQUEST_ORIGIN = /\b(?:\w*req|request|ctx)\.(?:headers\??\.origin\b|headers\[['"]origin['"]\]|(?:get|header)\(['"]origin['"]\))/i;
const FUNCTION_NODE = /^(?:Function\w*|ArrowFunctionExpression|ObjectMethod|ClassMethod)$/;

/** Functions that send credentials to whichever origin asks. One that compares the origin with anything has a list of its own. */
function credentialedOrigins(ast: AstNode, src: string): { line: number; wildcard: boolean }[] {
  const found: { line: number; wildcard: boolean }[] = [];
  walkAst(ast, (fn) => {
    if (!FUNCTION_NODE.test(fn.type)) return;
    const held = new Set<string>();
    let echo = 0;
    let wildcard = 0;
    let credentials = false;
    let compared = false;
    const isOrigin = (n: AstNode | null | undefined) => !!n && (REQUEST_ORIGIN.test(nodeText(src, n)) || held.has(nodeText(src, n)));
    const header = (name: string, value: AstNode, line: number) => {
      if (/^access-control-allow-origin$/i.test(name)) {
        // `origin || '*'` still answers with the caller's origin.
        const sides = value.type === 'LogicalExpression' ? [value.left as AstNode, value.right as AstNode] : [value];
        if (sides.some(isOrigin)) echo = line;
        else if (getStringValue(value) === '*') wildcard = line;
      }
      if (/^access-control-allow-credentials$/i.test(name) && /^['"`]?true['"`]?$/i.test(nodeText(src, value))) credentials = true;
    };
    walkAst(fn.body as AstNode, (n) => {
      if (FUNCTION_NODE.test(n.type)) return false;
      if (n.type === 'VariableDeclarator' && n.init) {
        const id = n.id as AstNode;
        if (id.type === 'Identifier' && isOrigin(n.init as AstNode) && !/\?|=>/.test(nodeText(src, n.init as AstNode).replace(/\?\?|\?\./g, ''))) held.add(String(id.name));
        if (id.type === 'ObjectPattern' && /\b(?:req|request)\.headers$/.test(nodeText(src, n.init as AstNode)) && /\borigin\b(?!\s*:)/.test(nodeText(src, id))) held.add('origin');
      }
      if (n.type === 'BinaryExpression') {
        const [left, right] = [n.left as AstNode, n.right as AstNode];
        const absent = (x: AstNode) => /^(?:undefined|null|''|""|'undefined'|"undefined")$/.test(nodeText(src, x));
        if ((isOrigin(left) && !absent(right)) || (isOrigin(right) && !absent(left))) compared = true;
      }
      if (n.type === 'MemberExpression' && n.computed && isOrigin(n.property as AstNode)) compared = true;
      if (n.type === 'CallExpression') {
        const callee = n.callee as AstNode;
        const method = getMemberName(callee) ?? '';
        const values = (n.arguments as AstNode[]) ?? [];
        const name = getStringValue(values[0]) || '';
        if (/^(?:setHeader|header|set|append)$/.test(method) && values.length >= 2) header(name, values[1], nodeLine(n));
        else if (!/^(?:log|info|debug|warn|error|get|header|setHeader|set|writeHead)$/.test(method) && (values.some(isOrigin) || isOrigin(callee.object as AstNode))) compared = true;
      }
      // `res.set({ 'Access-Control-Allow-Origin': origin, ... })`
      if (n.type === 'ObjectProperty') header(getStringValue(n.key as AstNode) || '', n.value as AstNode, nodeLine(n));
      return undefined;
    });
    if (credentials && !compared && (echo || wildcard)) found.push({ line: echo || wildcard, wildcard: !echo });
  });
  return found;
}
const MAX_CONFIG_FILE_BYTES = 256_000;
const MAX_OVERRIDE_DEPTH = 10;

interface ConfigKeyAssignment {
  key: string;
  rawValue: string;
  boolValue?: boolean;
  stringValue?: string;
  listValues?: string[];
  isEnvDriven: boolean;
  envFallbackValue?: string;
  line: number;
  file: string;
}

interface ParsedConfigModule {
  file: IngestedFile;
  ecosystem: 'python' | 'js_ts' | 'proxy' | 'deployment';
  frameworkHint: string;
  environment: ConfigEnvironmentKind;
  environmentReason: string;
  importsFrom: string[];
  assignments: Map<string, ConfigKeyAssignment>;
  parseFailed: boolean;
  dynamicConfigSignals: string[];
  middlewareList: { name: string; line: number }[];
  hasSqliteQuickstart: boolean;
  isReferencedByProdStartup: boolean;
}

export interface SupersededSuppression {
  file: string;
  key: string;
  reason: string;
}

export interface SecurityConfigAnalysisResult {
  detections: RawDetection[];
  supersededSuppressions: SupersededSuppression[];
  contextByFile: Map<string, SecurityConfigContextMetadata>;
  headerStates: Record<string, SecurityHeaderState>;
  coverage: ConfigurationCoverageSummary;
  engineRecord: EngineExecutionRecord;
  limitations: string[];
}

// ── Secret & Placeholder Redaction Helpers ──────────────────────────────────

const PLACEHOLDER_SECRET_REGEX =
  /^(?:changeme|change[-_]?(?:me|this)|replace[-_]?me|your[-_]?secret[-_]?(?:key|here)?|secret[-_]?key[-_]?here|example[-_]?secret|dummy[-_]?secret|test[-_]?secret|placeholder|todo|fixme|xxx+|sample|insecure|none|null|empty|<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\})$/i;

export function isLikelyPlaceholderSecret(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed.length < 4) return true;
  if (PLACEHOLDER_SECRET_REGEX.test(trimmed)) return true;
  if (/^<.*>$/.test(trimmed) || /^\[.*\]$/.test(trimmed)) return true;
  if (/^(?:your|my|example|sample|dummy|fake|mock|placeholder|test)[-_](?:secret|key|token)/i.test(trimmed)) {
    return true;
  }
  return false;
}

export function redactSecretValue(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length <= 6) return '[REDACTED]';
  return `${trimmed.slice(0, 3)}***[REDACTED:${trimmed.length}ch]`;
}

// ── Path & Environment Classification Helpers ───────────────────────────────

function normalizePath(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\.\//, '');
}

function isTestPath(filePath: string): boolean {
  const lower = normalizePath(filePath).toLowerCase();
  return (
    /(?:^|\/)(?:tests?|specs?|__tests__|fixtures?|mocks?|e2e)\//.test(lower) ||
    /(?:^|\/)test_[^/]+\.py$/.test(lower) ||
    /_test\.py$/.test(lower) ||
    /\.(?:test|spec)\.[cm]?[jt]sx?$/.test(lower) ||
    /(?:^|\/)(?:settings|config)[/_.-]?tests?\.(?:py|[cm]?[jt]s)$/.test(lower)
  );
}

function isExampleOrDocPath(filePath: string): boolean {
  const lower = normalizePath(filePath).toLowerCase();
  return (
    /(?:^|\/)\.env\.(?:example|sample|template|dist)$/i.test(lower) ||
    /(?:^|\/)(?:docs?|examples?)\//.test(lower) ||
    lower.endsWith('.md')
  );
}

function inferFileEnvironment(filePath: string): { env: ConfigEnvironmentKind; reason: string } {
  const lower = normalizePath(filePath).toLowerCase();
  const base = lower.split('/').pop() || lower;

  if (isTestPath(lower)) {
    return { env: 'testing', reason: `File path "${filePath}" matches test/fixture conventions.` };
  }
  if (
    /(?:^|[/_.-])(?:prod|production)(?:[/_.-]|\.(?:py|[cm]?[jt]s|json|ya?ml|env)$)/.test(lower) ||
    base === 'dockerfile' ||
    base === 'procfile' ||
    base === 'gunicorn.conf.py' ||
    base === 'uwsgi.ini' ||
    base === 'nginx.conf' ||
    base === 'caddyfile' ||
    base === 'vercel.json' ||
    base === 'netlify.toml'
  ) {
    return {
      env: 'production',
      reason: `File path "${filePath}" indicates production settings or deployment configuration.`,
    };
  }
  if (/(?:^|[/_.-])(?:staging|stage|preprod)(?:[/_.-]|\.(?:py|[cm]?[jt]s|json|ya?ml|env)$)/.test(lower)) {
    return { env: 'staging', reason: `File path "${filePath}" indicates staging configuration.` };
  }
  if (
    /(?:^|[/_.-])(?:dev|development|local|debug)(?:[/_.-]|\.(?:py|[cm]?[jt]s|json|ya?ml|env)$)/.test(lower) ||
    base === '.env.local' ||
    base === '.env.development'
  ) {
    return { env: 'development', reason: `File path "${filePath}" indicates local/development configuration.` };
  }
  return {
    env: 'unknown',
    reason: `File path "${filePath}" does not explicitly declare a deployment environment.`,
  };
}

function isProxyFile(filePath: string): boolean {
  const lower = normalizePath(filePath).toLowerCase();
  const base = lower.split('/').pop() || lower;
  return (
    base === 'nginx.conf' ||
    lower.endsWith('.nginx') ||
    base === 'caddyfile' ||
    base === 'vercel.json' ||
    base === 'netlify.toml' ||
    base === '_headers' ||
    base.startsWith('next.config.')
  );
}

function isDeploymentFile(filePath: string): boolean {
  const lower = normalizePath(filePath).toLowerCase();
  const base = lower.split('/').pop() || lower;
  return (
    base === 'dockerfile' ||
    base.startsWith('dockerfile.') ||
    base === 'procfile' ||
    base === 'gunicorn.conf.py' ||
    base === 'uwsgi.ini' ||
    /^docker-compose(?:\.[^/]+)?\.ya?ml$/.test(base)
  );
}

function isPythonFile(filePath: string): boolean {
  return filePath.toLowerCase().endsWith('.py');
}

function isJsTsBackendFile(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  if (!/\.(?:js|ts|mjs|cjs)$/.test(lower)) return false;
  if (lower.includes('/components/') || lower.includes('/frontend/') || lower.includes('/client/')) {
    return false;
  }
  return true;
}

function looksLikeConfigOrAppFile(file: IngestedFile): boolean {
  const lower = normalizePath(file.path).toLowerCase();
  const base = lower.split('/').pop() || lower;
  if (isProxyFile(lower) || isDeploymentFile(lower)) return true;
  if (isPythonFile(lower)) {
    if (
      /(?:settings|config|conf|wsgi|asgi|manage|app|main|server|middleware|security|cors|auth|views|routes|urls)\.py$/.test(
        base,
      ) ||
      /(?:^|\/)(?:settings|config|conf)\//.test(lower)
    ) {
      return true;
    }
    return /\b(?:DEBUG\s*=|SECRET_KEY\s*=|ALLOWED_HOSTS\s*=|MIDDLEWARE\s*=|CORSMiddleware|TrustedHostMiddleware|SessionMiddleware|CORS\(|ProxyFix|CSRF_TRUSTED_ORIGINS|SESSION_COOKIE_|app\.config\[|FastAPI\(|Starlette\(|Flask\(|set_cookie\()\b/.test(
      file.content,
    );
  }
  if (isJsTsBackendFile(lower)) {
    if (
      /(?:config|settings|server|app|index|main|middleware|security|cors|session|auth|env)\.[cm]?[jt]s$/.test(base) ||
      /(?:^|\/)(?:config|settings)\//.test(lower)
    ) {
      return true;
    }
    return /\b(?:express\(|helmet\(|cors\(|express-session|cookie-session|trust proxy|Access-Control-Allow-Origin|res\.cookie\(|process\.env\.)/.test(
      file.content,
    );
  }
  return false;
}

function makeConfigContext(opts: {
  environment: ConfigEnvironmentKind;
  environmentEvidence: string;
  effectiveConfigConfidence: Confidence;
  configCategory: SecurityConfigContextMetadata['configCategory'];
  configRelationshipChain: string[];
  resolvedValues: Record<string, string>;
  importedConfigSources?: string[];
  middlewareOrder?: string[];
  unresolvedValues?: string[];
  headerStates?: Record<string, SecurityHeaderState>;
  exploitabilityConditions: string;
}): SecurityConfigContextMetadata {
  return {
    environment: opts.environment,
    environmentEvidence: opts.environmentEvidence,
    effectiveConfigConfidence: opts.effectiveConfigConfidence,
    configCategory: opts.configCategory,
    configRelationshipChain: opts.configRelationshipChain,
    resolvedValues: opts.resolvedValues,
    importedConfigSources: opts.importedConfigSources || [],
    middlewareOrder: opts.middlewareOrder,
    unresolvedValues: opts.unresolvedValues,
    headerStates: opts.headerStates,
    exploitabilityConditions: opts.exploitabilityConditions,
  };
}

function redactEvidenceSecret(ev: CodeEvidenceLocation, rawSecret: string, redacted: string): CodeEvidenceLocation {
  if (!rawSecret) return ev;
  const scrub = (text: string): string => text.split(rawSecret).join(redacted);
  return {
    ...ev,
    snippet: scrub(ev.snippet),
    contextBefore: ev.contextBefore?.map((item) => ({ ...item, text: scrub(item.text) })),
    contextAfter: ev.contextAfter?.map((item) => ({ ...item, text: scrub(item.text) })),
  };
}

// ── Python Config Extraction ────────────────────────────────────────────────

function parsePythonStringList(raw: string): string[] {
  const out: string[] = [];
  const re = /['"]([^'"]*)['"]/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(raw)) !== null) {
    out.push(m[1]);
  }
  return out;
}

function stripPythonComment(line: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '\\') {
      i++;
      continue;
    }
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble) return line.slice(0, i);
  }
  return line;
}

function resolvePythonImportTarget(
  importerPath: string,
  moduleRef: string,
  allPythonPaths: Set<string>,
): string | null {
  const normImporter = normalizePath(importerPath);
  const importerDir = normImporter.includes('/') ? normImporter.slice(0, normImporter.lastIndexOf('/')) : '';

  if (moduleRef.startsWith('.')) {
    const dotMatch = moduleRef.match(/^(\.+)(.*)$/);
    if (!dotMatch) return null;
    const dots = dotMatch[1].length;
    const rest = dotMatch[2].replace(/\./g, '/');
    const dirParts = importerDir ? importerDir.split('/') : [];
    for (let i = 1; i < dots; i++) dirParts.pop();
    const baseDir = dirParts.join('/');
    const candidates = [
      baseDir ? `${baseDir}/${rest}.py` : `${rest}.py`,
      baseDir ? `${baseDir}/${rest}/__init__.py` : `${rest}/__init__.py`,
    ];
    for (const c of candidates) {
      const clean = c.replace(/^\/+/, '');
      if (allPythonPaths.has(clean)) return clean;
    }
    return null;
  }

  const slashPath = moduleRef.replace(/\./g, '/');
  for (const p of allPythonPaths) {
    if (p === `${slashPath}.py` || p.endsWith(`/${slashPath}.py`) || p === `${slashPath}/__init__.py`) {
      return p;
    }
  }
  return null;
}

function parsePythonConfigModule(
  file: IngestedFile,
  allPythonPaths: Set<string>,
): ParsedConfigModule {
  const normPath = normalizePath(file.path);
  const { env, reason } = inferFileEnvironment(normPath);
  const lines = file.content.split(/\r?\n/);
  const assignments = new Map<string, ConfigKeyAssignment>();
  const importsFrom: string[] = [];
  const dynamicConfigSignals: string[] = [];
  const middlewareList: { name: string; line: number }[] = [];

  let frameworkHint = 'Python';
  if (/\bdjango\b|INSTALLED_APPS|MIDDLEWARE\s*=|ALLOWED_HOSTS\s*=|TEMPLATES\s*=/.test(file.content)) {
    frameworkHint = 'Django';
  } else if (/\bflask\b|Flask\(|WTF_CSRF|SESSION_COOKIE/.test(file.content)) {
    frameworkHint = 'Flask';
  } else if (/\bfastapi\b|FastAPI\(|\bstarlette\b|Starlette\(|CORSMiddleware/.test(file.content)) {
    frameworkHint = 'FastAPI';
  }

  let parseFailed = false;
  const trimmedAll = file.content.trim();
  if (/^\s*(?:def|class)\s+\w+\([^)]*$/.test(trimmedAll) || /^\s*<<<|^\s*\{\{\{/.test(trimmedAll)) {
    parseFailed = true;
  }

  let inListKey: string | null = null;
  let listStartLine = 1;
  let listBuffer = '';

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNum = idx + 1;
    const rawLine = lines[idx];
    const cleanLine = stripPythonComment(rawLine).trim();
    if (!cleanLine) continue;

    if (
      /\bimportlib\.import_module\s*\(/.test(cleanLine) ||
      /\b__import__\s*\(/.test(cleanLine) ||
      /\bexec\s*\(\s*open\s*\(/.test(cleanLine) ||
      /app\.config\.from_envvar\s*\(/.test(cleanLine) ||
      /app\.config\.from_pyfile\s*\(\s*[^'"]/.test(cleanLine)
    ) {
      dynamicConfigSignals.push(`${normPath}:${lineNum} (${cleanLine.slice(0, 80)})`);
    }

    const fromImport = cleanLine.match(/^from\s+(\.{1,3}[A-Za-z0-9_.]*|[A-Za-z_][A-Za-z0-9_.]*)\s+import\s+(.+)$/);
    if (fromImport) {
      const target = resolvePythonImportTarget(normPath, fromImport[1], allPythonPaths);
      if (target && target !== normPath && !importsFrom.includes(target)) {
        importsFrom.push(target);
      }
    }

    if (inListKey) {
      listBuffer += ' ' + cleanLine;
      if (inListKey === 'MIDDLEWARE') {
        for (const item of parsePythonStringList(cleanLine)) {
          middlewareList.push({ name: item, line: lineNum });
        }
      }
      if (cleanLine.includes(']') || cleanLine.includes(')')) {
        const items = parsePythonStringList(listBuffer);
        assignments.set(inListKey, {
          key: inListKey,
          rawValue: listBuffer.trim().slice(0, 240),
          listValues: items,
          isEnvDriven: /os\.environ|os\.getenv|env\(/i.test(listBuffer),
          line: listStartLine,
          file: normPath,
        });
        inListKey = null;
        listBuffer = '';
      }
      continue;
    }

    const flaskCfgMatch = cleanLine.match(
      /^[A-Za-z_][A-Za-z0-9_.]*\.config\[['"]([A-Z_][A-Z0-9_]*)['"]\]\s*=\s*(.+)$/,
    );
    const assignMatch =
      flaskCfgMatch ||
      cleanLine.match(/^([A-Z][A-Z0-9_]{2,})\s*=\s*(.+)$/) ||
      cleanLine.match(/^[A-Za-z_][A-Za-z0-9_]*\.(secret_key|debug)\s*=\s*(.+)$/);

    if (assignMatch) {
      const rawKey = assignMatch[1];
      const key = rawKey === 'secret_key' ? 'SECRET_KEY' : rawKey === 'debug' ? 'DEBUG' : rawKey;
      const rhs = assignMatch[2].trim();

      if ((rhs.startsWith('[') && !rhs.includes(']')) || (rhs.startsWith('(') && !rhs.includes(')'))) {
        inListKey = key;
        listStartLine = lineNum;
        listBuffer = rhs;
        if (key === 'MIDDLEWARE') {
          for (const item of parsePythonStringList(rhs)) {
            middlewareList.push({ name: item, line: lineNum });
          }
        }
        continue;
      }

      const isEnvDriven =
        /\bos\.environ(?:\.get|\[)|\bos\.getenv\s*\(|\benv(?:\.bool|\.str|\.list)?\s*\(|\bconfig\s*\(/i.test(rhs);

      let boolValue: boolean | undefined;
      if (rhs === 'True') boolValue = true;
      else if (rhs === 'False') boolValue = false;

      let stringValue: string | undefined;
      const strLit = rhs.match(/^['"]([^'"]*)['"]$/);
      if (strLit) stringValue = strLit[1];

      let envFallbackValue: string | undefined;
      if (isEnvDriven) {
        const defaultArg = rhs.match(
          /(?:os\.environ\.get|os\.getenv|config)\s*\(\s*['"][^'"]+['"]\s*,\s*(?:default\s*=\s*)?['"]([^'"]+)['"]/,
        );
        const orFallback = rhs.match(/\bor\s+['"]([^'"]+)['"]/);
        const fb = defaultArg?.[1] || orFallback?.[1];
        if (fb) envFallbackValue = fb;
      }

      const listValues = rhs.startsWith('[') || rhs.startsWith('(') ? parsePythonStringList(rhs) : undefined;
      if (key === 'MIDDLEWARE' && listValues) {
        for (const item of listValues) {
          middlewareList.push({ name: item, line: lineNum });
        }
      }

      assignments.set(key, {
        key,
        rawValue: rhs.slice(0, 240),
        boolValue,
        stringValue,
        listValues,
        isEnvDriven,
        envFallbackValue,
        line: lineNum,
        file: normPath,
      });
    }
  }

  const hasSqliteQuickstart =
    /django\.db\.backends\.sqlite3/.test(file.content) &&
    /Quick-start development settings|unsuitable for production/i.test(file.content);

  return {
    file,
    ecosystem: 'python',
    frameworkHint,
    environment: env,
    environmentReason: reason,
    importsFrom,
    assignments,
    parseFailed,
    dynamicConfigSignals,
    middlewareList,
    hasSqliteQuickstart,
    isReferencedByProdStartup: false,
  };
}

// ── JS/TS Config Extraction via Babel AST ───────────────────────────────────

function resolveJsImportTarget(
  importerPath: string,
  specifier: string,
  allJsPaths: Set<string>,
): string | null {
  if (!specifier.startsWith('.')) return null;
  const normImporter = normalizePath(importerPath);
  const parts = normImporter.split('/');
  parts.pop();
  for (const seg of specifier.split('/')) {
    if (seg === '.' || seg === '') continue;
    if (seg === '..') parts.pop();
    else parts.push(seg);
  }
  const base = parts.join('/');
  const candidates = [
    base,
    `${base}.ts`,
    `${base}.js`,
    `${base}.mjs`,
    `${base}.cjs`,
    `${base}/index.ts`,
    `${base}/index.js`,
  ];
  for (const c of candidates) {
    if (allJsPaths.has(c)) return c;
  }
  return null;
}

function parseJsTsConfigModule(
  file: IngestedFile,
  allJsPaths: Set<string>,
): ParsedConfigModule {
  const normPath = normalizePath(file.path);
  const { env, reason } = inferFileEnvironment(normPath);
  const importsFrom: string[] = [];
  const assignments = new Map<string, ConfigKeyAssignment>();
  const dynamicConfigSignals: string[] = [];
  const middlewareList: { name: string; line: number }[] = [];

  const ast = parseSourceAst(file.content, file.path);
  if (!ast) {
    return {
      file,
      ecosystem: 'js_ts',
      frameworkHint: 'Node.js / Express',
      environment: env,
      environmentReason: reason,
      importsFrom,
      assignments,
      parseFailed: true,
      dynamicConfigSignals,
      middlewareList,
      hasSqliteQuickstart: false,
      isReferencedByProdStartup: false,
    };
  }

  const src = file.content;
  const frameworkHint = /\bexpress\b/.test(src) ? 'Express' : 'Node.js';

  walkAst(ast, (node) => {
    if (node.type === 'ImportDeclaration') {
      const spec = getStringValue(node.source as AstNode);
      if (spec) {
        const target = resolveJsImportTarget(normPath, spec, allJsPaths);
        if (target && target !== normPath && !importsFrom.includes(target)) {
          importsFrom.push(target);
        }
      }
    }

    if (node.type === 'CallExpression') {
      const calleeText = nodeText(src, node.callee as AstNode);
      const args = (node.arguments as AstNode[] | undefined) || [];
      if (calleeText === 'require' && args.length === 1) {
        const spec = getStringValue(args[0]);
        if (spec) {
          const target = resolveJsImportTarget(normPath, spec, allJsPaths);
          if (target && target !== normPath && !importsFrom.includes(target)) {
            importsFrom.push(target);
          }
        } else {
          dynamicConfigSignals.push(`${normPath}:${nodeLine(node)} (dynamic require)`);
        }
      }
    }

    if (node.type === 'ObjectProperty') {
      const keyName = (node.key as AstNode | undefined)?.name
        ? String((node.key as AstNode).name)
        : getStringValue(node.key as AstNode);
      if (
        keyName &&
        /^(?:debug|corsOrigin|allowedOrigins|cookieSecure|cookieHttpOnly|sameSite|trustProxy|jwtSecret|sessionSecret|secret)$/i.test(
          keyName,
        )
      ) {
        const valNode = node.value as AstNode | undefined;
        const rawValue = nodeText(src, valNode).slice(0, 200);
        const boolValue = valNode?.type === 'BooleanLiteral' ? Boolean(valNode.value) : undefined;
        const stringValue = getStringValue(valNode) ?? undefined;
        const isEnvDriven = /process\.env/.test(rawValue);
        let envFallbackValue: string | undefined;
        if (valNode?.type === 'LogicalExpression' && (valNode.operator === '||' || valNode.operator === '??')) {
          const leftTxt = nodeText(src, valNode.left as AstNode);
          const rightStr = getStringValue(valNode.right as AstNode);
          if (leftTxt.includes('process.env') && rightStr) {
            envFallbackValue = rightStr;
          }
        }
        assignments.set(keyName.toLowerCase(), {
          key: keyName.toLowerCase(),
          rawValue,
          boolValue,
          stringValue,
          isEnvDriven,
          envFallbackValue,
          line: nodeLine(node),
          file: normPath,
        });
      }
    }
  });

  return {
    file,
    ecosystem: 'js_ts',
    frameworkHint,
    environment: env,
    environmentReason: reason,
    importsFrom,
    assignments,
    parseFailed: false,
    dynamicConfigSignals,
    middlewareList,
    hasSqliteQuickstart: false,
    isReferencedByProdStartup: false,
  };
}

// ── Cross-File Override Resolution (with Cycle Guard) ───────────────────────

interface EffectiveSettingResolution {
  effectiveValue: ConfigKeyAssignment;
  overrideChain: string[];
  importedSources: string[];
  isOverriddenFromBase: boolean;
  cycleDetected: boolean;
}

function resolveEffectiveSetting(
  startPath: string,
  key: string,
  modulesByPath: Map<string, ParsedConfigModule>,
): EffectiveSettingResolution | null {
  const visited = new Set<string>();
  const chain: string[] = [];
  const importedSources: string[] = [];
  let cycleDetected = false;

  const walk = (modPath: string, depth: number): ConfigKeyAssignment | null => {
    if (depth > MAX_OVERRIDE_DEPTH) return null;
    if (visited.has(modPath)) {
      cycleDetected = true;
      return null;
    }
    visited.add(modPath);
    const mod = modulesByPath.get(modPath);
    if (!mod) return null;

    let inherited: ConfigKeyAssignment | null = null;
    for (const parentPath of mod.importsFrom) {
      if (!importedSources.includes(parentPath)) importedSources.push(parentPath);
      const pVal = walk(parentPath, depth + 1);
      if (pVal) inherited = pVal;
    }

    const local = mod.assignments.get(key) || null;
    if (local) {
      chain.push(
        `${modPath}:${local.line} (${key}=${local.boolValue ?? local.stringValue ?? local.rawValue.slice(0, 40)})`,
      );
      return local;
    }
    return inherited;
  };

  const effective = walk(startPath, 0);
  if (!effective) return null;
  return {
    effectiveValue: effective,
    overrideChain: chain,
    importedSources,
    isOverriddenFromBase: chain.length > 1 || effective.file !== startPath,
    cycleDetected,
  };
}

// ── Main Contextual Security Configuration Analyzer ─────────────────────────

export function runSecurityConfigAnalysis(
  files: IngestedFile[],
  mode: ScanMode,
  options?: { activateJsTs?: boolean; activatePython?: boolean },
): SecurityConfigAnalysisResult {
  const tStart = performance.now();
  const activateJsTs = options?.activateJsTs ?? true;
  const activatePython = options?.activatePython ?? true;

  if (mode === 'frontend') {
    return {
      detections: [],
      supersededSuppressions: [],
      contextByFile: new Map(),
      headerStates: {},
      coverage: {
        configFilesDiscovered: 0,
        configFilesAnalyzed: 0,
        configFilesFailed: 0,
        environmentsDetected: [],
        relationshipsTraced: 0,
        crossFileOverridesResolved: 0,
        middlewareStacksAnalyzed: 0,
        headersEvaluated: {},
        unresolvedConfigValues: 0,
        circularConfigImportsDetected: 0,
        budgetExhaustionReasons: [],
        timingsMs: { discoveryMs: 0, resolutionMs: 0, totalConfigMs: 0 },
      },
      engineRecord: {
        id: 'contextual-security-config',
        name: 'Contextual Security Configuration & Relationship Analyzer',
        layer: 'Layer 2 — Contextual Security Configuration',
        status: 'skipped',
        filesAnalyzed: 0,
        findingsProduced: 0,
        durationMs: 0,
        notes: 'Skipped in Frontend-only scan mode.',
      },
      limitations: [],
    };
  }

  const detections: RawDetection[] = [];
  const supersededSuppressions: SupersededSuppression[] = [];
  const contextByFile = new Map<string, SecurityConfigContextMetadata>();
  const limitations: string[] = [];
  const budgetExhaustionReasons: string[] = [];
  const emittedKeys = new Set<string>();

  const emitOnce = (key: string, det: RawDetection) => {
    if (emittedKeys.has(key)) return;
    emittedKeys.add(key);
    detections.push(det);
  };

  // ── Phase A: Discovery ────────────────────────────────────────────────────
  const tDiscStart = performance.now();
  const allPythonPaths = new Set<string>();
  const allJsPaths = new Set<string>();
  const candidateFiles: IngestedFile[] = [];

  for (const f of files) {
    const np = normalizePath(f.path);
    if (activatePython && isPythonFile(np)) allPythonPaths.add(np);
    if (activateJsTs && isJsTsBackendFile(np)) allJsPaths.add(np);
    if (isExampleOrDocPath(np)) continue;
    if (looksLikeConfigOrAppFile(f)) {
      if (isPythonFile(np) && !activatePython) continue;
      if (isJsTsBackendFile(np) && !activateJsTs) continue;
      candidateFiles.push(f);
    }
  }

  const discoveryMs = Math.max(0, Math.round((performance.now() - tDiscStart) * 100) / 100);
  const tResStart = performance.now();

  let configFilesParsed = 0;
  let configFilesFailed = 0;
  let crossFileOverridesResolved = 0;
  let relationshipsTraced = 0;
  let middlewareStacksAnalyzed = 0;
  let unresolvedConfigValues = 0;
  let circularConfigImportsDetected = 0;

  const modulesByPath = new Map<string, ParsedConfigModule>();
  const proxyConfiguredHeaders = new Set<string>();
  const appConfiguredHeaders = new Set<string>();
  const weakHeaders = new Set<string>();
  const middlewareConfiguredHeaders = new Set<string>();
  let hasProdDeploymentArtifact = false;
  let wsgiTargetModulePath: string | null = null;
  let wsgiStartupFile: string | null = null;

  for (const f of files) {
    const np = normalizePath(f.path);
    const base = np.toLowerCase().split('/').pop() || np;
    if (base === 'dockerfile' || base === 'procfile' || base === 'gunicorn.conf.py' || base === 'uwsgi.ini') {
      hasProdDeploymentArtifact = true;
    }
    if (isProxyFile(np)) {
      const lower = f.content.toLowerCase();
      if (lower.includes('content-security-policy')) proxyConfiguredHeaders.add('Content-Security-Policy');
      if (lower.includes('strict-transport-security')) proxyConfiguredHeaders.add('Strict-Transport-Security');
      if (lower.includes('x-content-type-options')) proxyConfiguredHeaders.add('X-Content-Type-Options');
      if (lower.includes('x-frame-options') || lower.includes('frame-ancestors')) {
        proxyConfiguredHeaders.add('X-Frame-Options');
      }
      if (lower.includes('referrer-policy')) proxyConfiguredHeaders.add('Referrer-Policy');
    }
    if (activatePython && (base === 'wsgi.py' || base === 'asgi.py' || base === 'dockerfile' || base === 'procfile')) {
      const m = f.content.match(/DJANGO_SETTINGS_MODULE['"]?\s*(?:,|:=|=)\s*['"]([A-Za-z0-9_.]+)['"]/);
      if (m) {
        const resolved = resolvePythonImportTarget(np, m[1], allPythonPaths);
        if (resolved) {
          wsgiTargetModulePath = resolved;
          wsgiStartupFile = np;
          relationshipsTraced++;
        }
      }
    }
  }

  const boundedCandidates = candidateFiles.slice(0, MAX_CONFIG_FILES);
  if (candidateFiles.length > MAX_CONFIG_FILES) {
    budgetExhaustionReasons.push(
      `Config file budget (${MAX_CONFIG_FILES}) reached; ${candidateFiles.length - MAX_CONFIG_FILES} additional config file(s) skipped.`,
    );
  }

  for (const file of boundedCandidates) {
    const np = normalizePath(file.path);
    if (file.content.length > MAX_CONFIG_FILE_BYTES) {
      budgetExhaustionReasons.push(`Config file "${np}" exceeds ${MAX_CONFIG_FILE_BYTES} byte budget.`);
      continue;
    }

    if (isPythonFile(np)) {
      const mod = parsePythonConfigModule(file, allPythonPaths);
      if (wsgiTargetModulePath && np === wsgiTargetModulePath) {
        mod.isReferencedByProdStartup = true;
        if (mod.environment === 'unknown' && hasProdDeploymentArtifact) {
          mod.environment = 'production';
          mod.environmentReason = `Loaded by ${wsgiStartupFile} alongside production deployment manifests.`;
        } else if (mod.environment === 'unknown' && !mod.hasSqliteQuickstart) {
          mod.environmentReason = `Default settings module referenced by ${wsgiStartupFile} (no separate prod/dev split found).`;
        }
      }
      if (mod.parseFailed) configFilesFailed++;
      else configFilesParsed++;
      unresolvedConfigValues += mod.dynamicConfigSignals.length;
      modulesByPath.set(np, mod);
    } else if (isJsTsBackendFile(np)) {
      const mod = parseJsTsConfigModule(file, allJsPaths);
      if (mod.parseFailed) configFilesFailed++;
      else configFilesParsed++;
      unresolvedConfigValues += mod.dynamicConfigSignals.length;
      modulesByPath.set(np, mod);
    } else if (isProxyFile(np) || isDeploymentFile(np)) {
      configFilesParsed++;
    }
  }

  // Detect circular config imports
  for (const [modPath, mod] of modulesByPath.entries()) {
    if (mod.importsFrom.length === 0) continue;
    const seen = new Set<string>([modPath]);
    const stack = [...mod.importsFrom];
    while (stack.length > 0) {
      const next = stack.pop()!;
      if (next === modPath) {
        circularConfigImportsDetected++;
        break;
      }
      if (seen.has(next)) continue;
      seen.add(next);
      const nextMod = modulesByPath.get(next);
      if (nextMod) stack.push(...nextMod.importsFrom);
    }
  }

  const prodPythonModules = Array.from(modulesByPath.values()).filter(
    (m) => m.ecosystem === 'python' && (m.environment === 'production' || m.isReferencedByProdStartup),
  );
  const prodJsModules = Array.from(modulesByPath.values()).filter(
    (m) => m.ecosystem === 'js_ts' && m.environment === 'production',
  );

  // Track safely overridden base keys
  const safelyOverriddenBaseKeys = new Map<string, string>();

  for (const pm of prodPythonModules) {
    const pmPath = normalizePath(pm.file.path);
    for (const parentPath of pm.importsFrom) {
      const parentMod = modulesByPath.get(parentPath);
      if (!parentMod) continue;
      relationshipsTraced++;
      for (const [k, baseAssign] of parentMod.assignments.entries()) {
        const res = resolveEffectiveSetting(pmPath, k, modulesByPath);
        if (!res) continue;
        if (res.cycleDetected) circularConfigImportsDetected++;
        if (res.effectiveValue.file !== parentPath) {
          crossFileOverridesResolved++;
          const safeOverride =
            (k === 'DEBUG' && res.effectiveValue.boolValue === false) ||
            (k === 'ALLOWED_HOSTS' && !(res.effectiveValue.listValues || []).includes('*')) ||
            ((k === 'SESSION_COOKIE_SECURE' ||
              k === 'SESSION_COOKIE_HTTPONLY' ||
              k === 'CSRF_COOKIE_SECURE') &&
              res.effectiveValue.boolValue === true) ||
            (k === 'SECRET_KEY' && res.effectiveValue.isEnvDriven && !res.effectiveValue.envFallbackValue) ||
            (k === 'CORS_ALLOW_ALL_ORIGINS' && res.effectiveValue.boolValue === false);
          if (safeOverride) {
            const reason = `Base setting \`${k}\` in ${parentPath}:${baseAssign.line} is safely overridden in production config ${pmPath}:${res.effectiveValue.line}.`;
            safelyOverriddenBaseKeys.set(`${parentPath}::${k}`, reason);
            supersededSuppressions.push({ file: parentPath, key: k, reason });
          }
        }
      }
    }
  }

  if (prodPythonModules.length > 0) {
    for (const mod of modulesByPath.values()) {
      if (mod.ecosystem !== 'python') continue;
      if ((mod.environment === 'development' || mod.environment === 'testing') && !mod.isReferencedByProdStartup) {
        const np = normalizePath(mod.file.path);
        for (const k of ['DEBUG', 'ALLOWED_HOSTS', 'SESSION_COOKIE_SECURE', 'CSRF_COOKIE_SECURE']) {
          if (mod.assignments.has(k)) {
            supersededSuppressions.push({
              file: np,
              key: k,
              reason: `${np} is a ${mod.environment}-only settings module; production configuration is defined separately.`,
            });
          }
        }
      }
    }
  }

  for (const pm of prodJsModules) {
    const pmPath = normalizePath(pm.file.path);
    for (const parentPath of pm.importsFrom) {
      const parentMod = modulesByPath.get(parentPath);
      if (!parentMod) continue;
      relationshipsTraced++;
      for (const [k, baseAssign] of parentMod.assignments.entries()) {
        const res = resolveEffectiveSetting(pmPath, k, modulesByPath);
        if (!res) continue;
        if (res.effectiveValue.file !== parentPath) {
          crossFileOverridesResolved++;
          const safeOverride =
            (k === 'debug' && res.effectiveValue.boolValue === false) ||
            (k === 'cookiesecure' && res.effectiveValue.boolValue === true) ||
            (k === 'cookiehttponly' && res.effectiveValue.boolValue === true) ||
            (k === 'corsorigin' && res.effectiveValue.stringValue !== '*');
          if (safeOverride) {
            const reason = `Base setting \`${k}\` in ${parentPath}:${baseAssign.line} is safely overridden in production config ${pmPath}:${res.effectiveValue.line}.`;
            safelyOverriddenBaseKeys.set(`${parentPath}::${k}`, reason);
            supersededSuppressions.push({ file: parentPath, key: k, reason });
          }
        }
      }
    }
  }

  // ── Phase B: Security Header 5-State Evaluation ───────────────────────────
  const CORE_HEADERS = [
    'Content-Security-Policy',
    'Strict-Transport-Security',
    'X-Content-Type-Options',
    'X-Frame-Options',
    'Referrer-Policy',
  ];

  for (const mod of modulesByPath.values()) {
    const content = mod.file.content;
    if (mod.ecosystem === 'python') {
      const mwNames = mod.middlewareList.map((m) => m.name);
      if (mwNames.some((m) => m.includes('SecurityMiddleware'))) {
        middlewareConfiguredHeaders.add('X-Content-Type-Options');
        middlewareConfiguredHeaders.add('Referrer-Policy');
        if (
          mod.assignments.get('SECURE_HSTS_SECONDS') &&
          !/^0$/.test(mod.assignments.get('SECURE_HSTS_SECONDS')!.rawValue)
        ) {
          appConfiguredHeaders.add('Strict-Transport-Security');
        }
      }
      if (mwNames.some((m) => m.includes('XFrameOptionsMiddleware'))) {
        middlewareConfiguredHeaders.add('X-Frame-Options');
      }
      if (/\bTalisman\s*\(|\bSecurityHeadersMiddleware\b|\bCSPMiddleware\b/.test(content)) {
        middlewareConfiguredHeaders.add('Content-Security-Policy');
        middlewareConfiguredHeaders.add('X-Content-Type-Options');
        middlewareConfiguredHeaders.add('X-Frame-Options');
        middlewareConfiguredHeaders.add('Strict-Transport-Security');
      }
      if (/['"]Content-Security-Policy['"]/i.test(content)) appConfiguredHeaders.add('Content-Security-Policy');
      if (/['"]X-Content-Type-Options['"]/i.test(content)) appConfiguredHeaders.add('X-Content-Type-Options');
      if (/['"]X-Frame-Options['"]/i.test(content)) appConfiguredHeaders.add('X-Frame-Options');
      if (/['"]Strict-Transport-Security['"]/i.test(content)) appConfiguredHeaders.add('Strict-Transport-Security');
      if (/['"]Referrer-Policy['"]/i.test(content)) appConfiguredHeaders.add('Referrer-Policy');
    } else if (mod.ecosystem === 'js_ts') {
      if (/\bhelmet\s*\(/.test(content)) {
        middlewareConfiguredHeaders.add('Content-Security-Policy');
        middlewareConfiguredHeaders.add('Strict-Transport-Security');
        middlewareConfiguredHeaders.add('X-Content-Type-Options');
        middlewareConfiguredHeaders.add('X-Frame-Options');
        middlewareConfiguredHeaders.add('Referrer-Policy');
      }
      if (/['"]Content-Security-Policy['"]/i.test(content)) appConfiguredHeaders.add('Content-Security-Policy');
      if (/['"]X-Content-Type-Options['"]/i.test(content)) appConfiguredHeaders.add('X-Content-Type-Options');
      if (/['"]X-Frame-Options['"]/i.test(content)) appConfiguredHeaders.add('X-Frame-Options');
      if (/['"]Strict-Transport-Security['"]/i.test(content)) appConfiguredHeaders.add('Strict-Transport-Security');
      if (/['"]Referrer-Policy['"]/i.test(content)) appConfiguredHeaders.add('Referrer-Policy');
    }
  }

  const headerStates: Record<string, SecurityHeaderState> = {};
  for (const h of CORE_HEADERS) {
    if (weakHeaders.has(h)) headerStates[h] = 'weak_configuration';
    else if (appConfiguredHeaders.has(h)) headerStates[h] = 'explicitly_configured';
    else if (middlewareConfiguredHeaders.has(h)) headerStates[h] = 'middleware_configured';
    else if (proxyConfiguredHeaders.has(h)) headerStates[h] = 'proxy_configured';
    else headerStates[h] = 'absent_in_app_code';
  }

  // ── Phase C: Python Contextual Security Configuration Checks ──────────────
  if (activatePython) {
    for (const mod of modulesByPath.values()) {
      if (mod.ecosystem !== 'python' || mod.environment === 'testing') continue;
      const np = normalizePath(mod.file.path);
      const isDevOnlyWithProdSplit =
        mod.environment === 'development' && !mod.isReferencedByProdStartup && prodPythonModules.length > 0;
      if (isDevOnlyWithProdSplit) continue;

      const relChainBase: string[] = [];
      if (mod.isReferencedByProdStartup && wsgiStartupFile) {
        relChainBase.push(`Startup (${wsgiStartupFile}) -> ${np}`);
      } else {
        relChainBase.push(`Config (${np})`);
      }

      const defaultCtx = makeConfigContext({
        environment: mod.environment,
        environmentEvidence: mod.environmentReason,
        effectiveConfigConfidence: mod.environment === 'production' || mod.isReferencedByProdStartup ? 'High' : 'Medium',
        configCategory: 'debug_mode',
        configRelationshipChain: relChainBase,
        resolvedValues: {},
        importedConfigSources: [...mod.importsFrom],
        middlewareOrder: mod.middlewareList.length > 0 ? mod.middlewareList.map((m) => m.name) : undefined,
        unresolvedValues: mod.dynamicConfigSignals.length > 0 ? [...mod.dynamicConfigSignals] : undefined,
        headerStates: { ...headerStates },
        exploitabilityConditions:
          mod.environment === 'production'
            ? 'Applies directly to production deployment settings.'
            : 'Depends on whether this configuration module is loaded in external deployments without override.',
      });
      contextByFile.set(np, defaultCtx);

      // 1. Inherited unsafe settings in explicit production settings file
      if (mod.environment === 'production' && mod.importsFrom.length > 0) {
        for (const checkKey of ['DEBUG', 'ALLOWED_HOSTS', 'SESSION_COOKIE_SECURE', 'CSRF_COOKIE_SECURE']) {
          if (mod.assignments.has(checkKey)) continue;
          const resolved = resolveEffectiveSetting(np, checkKey, modulesByPath);
          if (!resolved) continue;
          const eff = resolved.effectiveValue;
          const isUnsafe =
            (checkKey === 'DEBUG' && eff.boolValue === true) ||
            (checkKey === 'ALLOWED_HOSTS' && (eff.listValues || []).includes('*')) ||
            ((checkKey === 'SESSION_COOKIE_SECURE' || checkKey === 'CSRF_COOKIE_SECURE') && eff.boolValue === false);
          if (isUnsafe) {
            crossFileOverridesResolved++;
            relationshipsTraced++;
            const ruleId =
              checkKey === 'DEBUG'
                ? 'CFG-CTX-DEBUG'
                : checkKey === 'ALLOWED_HOSTS'
                  ? 'CFG-CTX-HOSTS'
                  : 'CFG-CTX-COOKIE';
            const cat: SecurityConfigContextMetadata['configCategory'] =
              checkKey === 'DEBUG'
                ? 'debug_mode'
                : checkKey === 'ALLOWED_HOSTS'
                  ? 'host_validation'
                  : 'cookie_security';
            emitOnce(`${ruleId}:inherited:${np}:${checkKey}`, {
              ruleId,
              vulnFamily: `ctx-inherited-${checkKey.toLowerCase()}`,
              sinkKey: `${np}:inherited:${checkKey}`,
              title: `Production Config Inherits Unsafe ${checkKey} from ${eff.file}`,
              description: `Production settings file "${np}" imports base configuration from "${eff.file}" without overriding \`${checkKey}\`, leaving the unsafe base setting effective in production.`,
              vulnerabilityCategory: 'Contextual Security Misconfiguration',
              cweId: checkKey === 'DEBUG' ? 'CWE-489' : checkKey === 'ALLOWED_HOSTS' ? 'CWE-644' : 'CWE-614',
              owaspCategory: 'A05:2021 - Security Misconfiguration',
              severity: checkKey === 'DEBUG' ? 'High' : 'Medium',
              confidence: 'High',
              verificationStatus: 'Confirmed',
              verificationRationale: `Cross-file config resolution traced \`${checkKey}\` from ${eff.file}:${eff.line} into production module ${np} with no overriding assignment.`,
              engine: 'Contextual Security Configuration & Relationship Analyzer',
              file: np,
              line: 1,
              evidence: buildCodeEvidence(mod.file, 1, 'Contextual Security Configuration & Relationship Analyzer', {
                note: `Inherits ${checkKey} from ${eff.file}:${eff.line}`,
              }),
              perspectives: getRulePerspectives(ruleId),
              userFriendlyExplanation: `Your production settings file inherits an unsafe \`${checkKey}\` setting from the shared base config without overriding it.`,
              technicalExplanation: `Effective value chain: ${resolved.overrideChain.join(' -> ')} -> ${np} (not overridden).`,
              attackScenario:
                checkKey === 'DEBUG'
                  ? 'Unhandled errors in production expose stack traces, settings, and secrets to external callers.'
                  : 'Production requests inherit weakened transport/host security controls from base configuration.',
              potentialImpact: 'Production deployment runs with weakened security defaults.',
              recommendedRemediation:
                checkKey === 'DEBUG'
                  ? `Explicitly set \`DEBUG = False\` in ${np}.`
                  : checkKey === 'ALLOWED_HOSTS'
                    ? `Explicitly set \`ALLOWED_HOSTS = ["your-prod-domain.example.com"]\` in ${np}.`
                    : `Explicitly set \`${checkKey} = True\` in ${np}.`,
              verificationMethod: `Inspect effective \`${checkKey}\` under production settings and rescan.`,
              references: [
                { standard: 'CWE', id: checkKey === 'DEBUG' ? 'CWE-489' : 'CWE-614', label: 'Security Misconfiguration' },
                { standard: 'OWASP', id: 'A05:2021', label: 'Security Misconfiguration' },
              ],
              affectedComponents: [`${mod.frameworkHint} Production Configuration`],
              configContext: makeConfigContext({
                environment: 'production',
                environmentEvidence: mod.environmentReason,
                effectiveConfigConfidence: 'High',
                configCategory: cat,
                configRelationshipChain: [...relChainBase, ...resolved.overrideChain, `${np} (not overridden)`],
                resolvedValues: { [checkKey]: eff.rawValue },
                importedConfigSources: resolved.importedSources,
                headerStates: { ...headerStates },
                exploitabilityConditions: `Active whenever ${np} is loaded in production without external runtime overrides.`,
              }),
            });
          }
        }
      }

      // 2. Hardcoded SECRET_KEY or weak env fallback
      const secretAssign = mod.assignments.get('SECRET_KEY');
      if (secretAssign && !safelyOverriddenBaseKeys.has(`${np}::SECRET_KEY`) && !docstringLines(np, mod.file.content.split(/\r?\n/)).has(secretAssign.line)) {
        const rawCandidate = secretAssign.envFallbackValue || secretAssign.stringValue;
        if (rawCandidate && !isLikelyPlaceholderSecret(rawCandidate)) {
          const isFallback = Boolean(secretAssign.envFallbackValue);
          const redacted = redactSecretValue(rawCandidate);
          const isProd = mod.environment === 'production' || mod.isReferencedByProdStartup;
          emitOnce(`CFG-CTX-SECRET:${np}:${secretAssign.line}`, {
            ruleId: 'CFG-CTX-SECRET',
            vulnFamily: 'ctx-hardcoded-secret-key',
            sinkKey: `${np}:SECRET_KEY@${secretAssign.line}`,
            title: isFallback
              ? `${mod.frameworkHint} SECRET_KEY Falls Back to Hardcoded Value (${redacted})`
              : `Hardcoded ${mod.frameworkHint} SECRET_KEY Committed in Source (${redacted})`,
            description: isFallback
              ? `\`SECRET_KEY\` in "${np}:${secretAssign.line}" reads from the environment but falls back to a hardcoded default (${redacted}). If the environment variable is unset in production, sessions and CSRF tokens are signed with a known key.`
              : `\`SECRET_KEY\` in "${np}:${secretAssign.line}" is hardcoded directly in source code (${redacted}), allowing attackers with repository access to forge session cookies, password reset tokens, and signed data.`,
            vulnerabilityCategory: 'Hardcoded Cryptographic Secret',
            cweId: 'CWE-798',
            owaspCategory: 'A02:2021 - Cryptographic Failures',
            severity: isProd ? 'High' : 'Medium',
            confidence: 'High',
            verificationStatus: isProd ? 'Confirmed' : mod.hasSqliteQuickstart ? 'Strong Evidence' : 'Confirmed',
            verificationRationale: isFallback
              ? `Detected environment lookup with hardcoded string fallback (${redacted}) at ${np}:${secretAssign.line}.`
              : `Detected non-placeholder hardcoded \`SECRET_KEY\` (${redacted}) at ${np}:${secretAssign.line}.`,
            engine: 'Contextual Security Configuration & Relationship Analyzer',
            file: np,
            line: secretAssign.line,
            evidence: redactEvidenceSecret(
              buildCodeEvidence(mod.file, secretAssign.line, 'Contextual Security Configuration & Relationship Analyzer', {
                note: `Secret value redacted (${redacted})`,
              }),
              rawCandidate,
              redacted,
            ),
            perspectives: getRulePerspectives('CFG-CTX-SECRET'),
            userFriendlyExplanation:
              'Your application signs session cookies and security tokens using a secret key embedded in source code. Anyone who sees the repository can forge authenticated sessions.',
            technicalExplanation: `${mod.frameworkHint} relies on \`SECRET_KEY\` for HMAC cookie signing, CSRF tokens, and cryptographic derivations. Hardcoded keys or insecure fallbacks break confidentiality and integrity.`,
            attackScenario:
              'An attacker obtains the committed key from source control and signs forged admin session cookies offline.',
            potentialImpact: 'Complete authentication bypass and session forgery.',
            recommendedRemediation:
              'Load `SECRET_KEY` strictly from a required environment variable without a hardcoded fallback (e.g. `SECRET_KEY = os.environ["SECRET_KEY"]`) and rotate the exposed key.',
            remediationExample: {
              beforeLabel: 'Fail-closed environment secret',
              afterCode: `import os\nSECRET_KEY = os.environ["SECRET_KEY"]`,
            },
            verificationMethod: 'Remove the hardcoded secret/fallback, verify startup fails closed when unset, and rescan.',
            references: [
              { standard: 'CWE', id: 'CWE-798', label: 'Use of Hard-coded Credentials' },
              { standard: 'OWASP', id: 'A02:2021', label: 'Cryptographic Failures' },
            ],
            affectedComponents: [`${mod.frameworkHint} Session & Token Signing`],
            configContext: makeConfigContext({
              environment: mod.environment,
              environmentEvidence: mod.environmentReason,
              effectiveConfigConfidence: isProd ? 'High' : 'Medium',
              configCategory: 'secret_management',
              configRelationshipChain: [...relChainBase, 'SECRET_KEY -> Session/CSRF Signing'],
              resolvedValues: { SECRET_KEY: redacted },
              importedConfigSources: [...mod.importsFrom],
              exploitabilityConditions: isFallback
                ? 'Exploitable whenever the SECRET_KEY environment variable is unset or empty at runtime.'
                : 'Exploitable by anyone with read access to the repository or build artifacts.',
            }),
          });
        }
      }

      // 3. Django CSRF_TRUSTED_ORIGINS wildcard
      const csrfOrigins = mod.assignments.get('CSRF_TRUSTED_ORIGINS');
      if (csrfOrigins?.listValues?.some((v) => v === '*' || /^https?:\/\/\*(?:$|:|\/)/.test(v))) {
        emitOnce(`CFG-CTX-CSRF:origins:${np}:${csrfOrigins.line}`, {
          ruleId: 'CFG-CTX-CSRF',
          vulnFamily: 'ctx-django-csrf-wildcard-origins',
          sinkKey: `${np}:CSRF_TRUSTED_ORIGINS@${csrfOrigins.line}`,
          title: 'Overly Broad Wildcard in Django CSRF_TRUSTED_ORIGINS',
          description: `\`CSRF_TRUSTED_ORIGINS\` in "${np}:${csrfOrigins.line}" includes a wildcard origin, allowing arbitrary origins to pass Django's Origin-based CSRF check.`,
          vulnerabilityCategory: 'CSRF Configuration Weakness',
          cweId: 'CWE-352',
          owaspCategory: 'A05:2021 - Security Misconfiguration',
          severity: 'High',
          confidence: 'High',
          verificationStatus: 'Confirmed',
          verificationRationale: `Verified wildcard entry in \`CSRF_TRUSTED_ORIGINS\` at ${np}:${csrfOrigins.line}.`,
          engine: 'Contextual Security Configuration & Relationship Analyzer',
          file: np,
          line: csrfOrigins.line,
          evidence: buildCodeEvidence(mod.file, csrfOrigins.line, 'Contextual Security Configuration & Relationship Analyzer'),
          perspectives: getRulePerspectives('CFG-CTX-CSRF'),
          userFriendlyExplanation: 'Allowing wildcard origins in `CSRF_TRUSTED_ORIGINS` lets untrusted websites bypass Django origin verification.',
          technicalExplanation: 'Django checks the HTTP `Origin` header against `CSRF_TRUSTED_ORIGINS` for unsafe cross-origin requests; wildcards defeat this boundary.',
          attackScenario: 'A third-party domain passes Origin checks when submitting forged cross-site requests.',
          potentialImpact: 'Weakened CSRF protection on authenticated state-changing endpoints.',
          recommendedRemediation: 'Replace wildcard origins in `CSRF_TRUSTED_ORIGINS` with explicit trusted HTTPS origins (e.g. `["https://app.example.com"]`).',
          remediationExample: {
            beforeLabel: 'Explicit Django CSRF trusted origins',
            afterCode: `CSRF_TRUSTED_ORIGINS = ["https://app.example.com"]`,
          },
          verificationMethod: 'Verify `CSRF_TRUSTED_ORIGINS` contains only explicit trusted origins and rescan.',
          references: [{ standard: 'CWE', id: 'CWE-352', label: 'Cross-Site Request Forgery' }],
          affectedComponents: ['Django CSRF Protection'],
          configContext: makeConfigContext({
            environment: mod.environment,
            environmentEvidence: mod.environmentReason,
            effectiveConfigConfidence: 'High',
            configCategory: 'csrf_config',
            configRelationshipChain: [...relChainBase, 'CsrfViewMiddleware -> Origin Verification'],
            resolvedValues: { CSRF_TRUSTED_ORIGINS: csrfOrigins.rawValue },
            importedConfigSources: [...mod.importsFrom],
            exploitabilityConditions: 'Applies to cross-origin unsafe HTTP requests guarded by Origin checks.',
          }),
        });
      }

      // 4. Flask WTF_CSRF_ENABLED = False
      const wtfCsrf = mod.assignments.get('WTF_CSRF_ENABLED');
      // Test clients post without tokens, so a testing config switches the check off on purpose.
      const testConfig = !!wtfCsrf && /^class\s+\w*test/i.test(mod.file.content.split('\n').slice(0, wtfCsrf.line).reverse().find((l) => /^\S/.test(l) && !/^[#)\]}]/.test(l)) ?? '');
      if (wtfCsrf && wtfCsrf.boolValue === false && !testConfig) {
        emitOnce(`CFG-CTX-CSRF:wtf:${np}:${wtfCsrf.line}`, {
          ruleId: 'CFG-CTX-CSRF',
          vulnFamily: 'ctx-flask-wtf-csrf-disabled',
          sinkKey: `${np}:WTF_CSRF_ENABLED@${wtfCsrf.line}`,
          title: 'Flask-WTF CSRF Protection Explicitly Disabled (WTF_CSRF_ENABLED = False)',
          description: `\`WTF_CSRF_ENABLED = False\` in "${np}:${wtfCsrf.line}" globally disables CSRF token validation across Flask-WTF forms and views.`,
          vulnerabilityCategory: 'CSRF Configuration Weakness',
          cweId: 'CWE-352',
          owaspCategory: 'A01:2021 - Broken Access Control',
          severity: 'High',
          confidence: 'High',
          verificationStatus: 'Confirmed',
          verificationRationale: `Detected explicit \`WTF_CSRF_ENABLED = False\` at ${np}:${wtfCsrf.line}.`,
          engine: 'Contextual Security Configuration & Relationship Analyzer',
          file: np,
          line: wtfCsrf.line,
          evidence: buildCodeEvidence(mod.file, wtfCsrf.line, 'Contextual Security Configuration & Relationship Analyzer'),
          perspectives: getRulePerspectives('CFG-CTX-CSRF'),
          userFriendlyExplanation: 'Disabling `WTF_CSRF_ENABLED` turns off anti-CSRF token checks across your Flask application.',
          technicalExplanation: 'With `WTF_CSRF_ENABLED = False`, cookie-authenticated POST endpoints accept cross-site form submissions without a valid CSRF token.',
          attackScenario: 'A malicious page submits a forged POST request using the victim’s active Flask session cookie.',
          potentialImpact: 'Unauthorized state changes under authenticated user sessions.',
          recommendedRemediation: 'Set `WTF_CSRF_ENABLED = True` outside unit-test configurations.',
          remediationExample: { beforeLabel: 'Enable Flask-WTF CSRF', afterCode: `WTF_CSRF_ENABLED = True` },
          verificationMethod: 'Confirm `WTF_CSRF_ENABLED = True` and test that POST requests without CSRF tokens return HTTP 400.',
          references: [{ standard: 'CWE', id: 'CWE-352', label: 'Cross-Site Request Forgery' }],
          affectedComponents: ['Flask-WTF CSRF Middleware'],
          configContext: makeConfigContext({
            environment: mod.environment,
            environmentEvidence: mod.environmentReason,
            effectiveConfigConfidence: 'High',
            configCategory: 'csrf_config',
            configRelationshipChain: [...relChainBase, 'Flask-WTF CSRFProtect -> Form/Route Validation'],
            resolvedValues: { WTF_CSRF_ENABLED: 'False' },
            exploitabilityConditions: 'Applies to all cookie-authenticated state-changing forms/routes.',
          }),
        });
      }

      // 5. Django MIDDLEWARE stack analysis
      if (mod.middlewareList.length > 0) {
        middlewareStacksAnalyzed++;
        relationshipsTraced++;
        const mwNames = mod.middlewareList.map((m) => m.name);
        const mwLine = mod.assignments.get('MIDDLEWARE')?.line || mod.middlewareList[0].line;
        const sessionIdx = mwNames.findIndex((m) => m.includes('SessionMiddleware'));
        const authIdx = mwNames.findIndex((m) => m.includes('AuthenticationMiddleware'));
        const csrfIdx = mwNames.findIndex((m) => m.includes('CsrfViewMiddleware'));
        const secIdx = mwNames.findIndex((m) => m.includes('SecurityMiddleware'));

        if (sessionIdx !== -1 && csrfIdx === -1) {
          emitOnce(`CFG-CTX-CSRF:mw-missing:${np}`, {
            ruleId: 'CFG-CTX-CSRF',
            vulnFamily: 'ctx-django-csrf-middleware-missing',
            sinkKey: `${np}:MIDDLEWARE:missing-csrf`,
            title: 'Django MIDDLEWARE Enables Sessions Without CsrfViewMiddleware',
            description: `Django \`MIDDLEWARE\` in "${np}:${mwLine}" includes \`SessionMiddleware\` for cookie-based sessions but omits \`django.middleware.csrf.CsrfViewMiddleware\`.`,
            vulnerabilityCategory: 'CSRF Configuration Weakness',
            cweId: 'CWE-352',
            owaspCategory: 'A01:2021 - Broken Access Control',
            severity: 'High',
            confidence: 'High',
            verificationStatus: 'Confirmed',
            verificationRationale: `Explicit Django \`MIDDLEWARE\` stack at ${np}:${mwLine} enables \`SessionMiddleware\` without \`CsrfViewMiddleware\`.`,
            engine: 'Contextual Security Configuration & Relationship Analyzer',
            file: np,
            line: mwLine,
            evidence: buildCodeEvidence(mod.file, mwLine, 'Contextual Security Configuration & Relationship Analyzer'),
            perspectives: getRulePerspectives('CFG-CTX-CSRF'),
            userFriendlyExplanation: 'Your Django middleware enables browser session cookies without enabling Django’s built-in CSRF protection middleware.',
            technicalExplanation: 'Removing `CsrfViewMiddleware` from `MIDDLEWARE` exposes all cookie-authenticated Django views to cross-site request forgery.',
            attackScenario: 'A cross-origin form submits authenticated POST actions without a CSRF token.',
            potentialImpact: 'Unauthorized actions executed under logged-in user sessions.',
            recommendedRemediation: "Add `'django.middleware.csrf.CsrfViewMiddleware'` to `MIDDLEWARE` after `CommonMiddleware`.",
            verificationMethod: 'Restore `CsrfViewMiddleware` in `MIDDLEWARE` and verify missing-token POSTs return HTTP 403.',
            references: [{ standard: 'CWE', id: 'CWE-352', label: 'Cross-Site Request Forgery' }],
            affectedComponents: ['Django Middleware Stack'],
            configContext: makeConfigContext({
              environment: mod.environment,
              environmentEvidence: mod.environmentReason,
              effectiveConfigConfidence: 'High',
              configCategory: 'csrf_config',
              configRelationshipChain: [...relChainBase, 'MIDDLEWARE -> SessionMiddleware (missing CsrfViewMiddleware)'],
              resolvedValues: { MIDDLEWARE: `${mwNames.length} middleware entries` },
              middlewareOrder: mwNames,
              exploitabilityConditions: 'Applies to all cookie-authenticated state-changing Django views.',
            }),
          });
        }

        if (sessionIdx !== -1 && authIdx !== -1 && authIdx < sessionIdx) {
          emitOnce(`CFG-CTX-MIDDLEWARE:auth-before-session:${np}`, {
            ruleId: 'CFG-CTX-MIDDLEWARE',
            vulnFamily: 'ctx-django-middleware-order',
            sinkKey: `${np}:MIDDLEWARE:auth-order`,
            title: 'Django Middleware Ordering Error: AuthenticationMiddleware Before SessionMiddleware',
            description: `In "${np}:${mwLine}", \`AuthenticationMiddleware\` is registered before \`SessionMiddleware\`, breaking session-backed authentication context resolution.`,
            vulnerabilityCategory: 'Middleware Ordering Misconfiguration',
            cweId: 'CWE-287',
            owaspCategory: 'A05:2021 - Security Misconfiguration',
            severity: 'Medium',
            confidence: 'High',
            verificationStatus: 'Confirmed',
            verificationRationale: `Middleware order index: AuthenticationMiddleware (${authIdx}) precedes SessionMiddleware (${sessionIdx}).`,
            engine: 'Contextual Security Configuration & Relationship Analyzer',
            file: np,
            line: mwLine,
            evidence: buildCodeEvidence(mod.file, mwLine, 'Contextual Security Configuration & Relationship Analyzer'),
            perspectives: getRulePerspectives('CFG-CTX-MIDDLEWARE'),
            userFriendlyExplanation: 'Django processes middleware in top-to-bottom order. `SessionMiddleware` must run before `AuthenticationMiddleware`.',
            technicalExplanation: '`AuthenticationMiddleware` depends on `request.session` populated by `SessionMiddleware`.',
            attackScenario: 'Misordered authentication middleware causes inconsistent session handling or startup/runtime authorization failures.',
            potentialImpact: 'Broken or inconsistent request authentication pipeline.',
            recommendedRemediation: 'Place `django.contrib.sessions.middleware.SessionMiddleware` above `django.contrib.auth.middleware.AuthenticationMiddleware`.',
            verificationMethod: 'Reorder `MIDDLEWARE` and verify Django system checks (`manage.py check --deploy`) pass.',
            references: [{ standard: 'OWASP', id: 'A05:2021', label: 'Security Misconfiguration' }],
            affectedComponents: ['Django Middleware Stack'],
            configContext: makeConfigContext({
              environment: mod.environment,
              environmentEvidence: mod.environmentReason,
              effectiveConfigConfidence: 'High',
              configCategory: 'middleware_order',
              configRelationshipChain: [...relChainBase, `MIDDLEWARE[${authIdx}] Auth before MIDDLEWARE[${sessionIdx}] Session`],
              resolvedValues: { AuthenticationMiddleware: `#${authIdx}`, SessionMiddleware: `#${sessionIdx}` },
              middlewareOrder: mwNames,
              exploitabilityConditions: 'Triggers on every authenticated HTTP request.',
            }),
          });
        }

        if (secIdx > 2) {
          emitOnce(`CFG-CTX-MIDDLEWARE:sec-late:${np}`, {
            ruleId: 'CFG-CTX-MIDDLEWARE',
            vulnFamily: 'ctx-django-security-middleware-late',
            sinkKey: `${np}:MIDDLEWARE:sec-order`,
            title: 'Django SecurityMiddleware Positioned Late in MIDDLEWARE Stack',
            description: `\`SecurityMiddleware\` is at position ${secIdx + 1} in "${np}:${mwLine}". Django recommends placing \`SecurityMiddleware\` at the top of \`MIDDLEWARE\` so HTTPS redirects and security headers apply to all responses.`,
            vulnerabilityCategory: 'Middleware Ordering Misconfiguration',
            cweId: 'CWE-693',
            owaspCategory: 'A05:2021 - Security Misconfiguration',
            severity: 'Low',
            confidence: 'High',
            verificationStatus: 'Strong Evidence',
            verificationRationale: `SecurityMiddleware appears at index ${secIdx} (after ${secIdx} other middleware layers).`,
            engine: 'Contextual Security Configuration & Relationship Analyzer',
            file: np,
            line: mwLine,
            evidence: buildCodeEvidence(mod.file, mwLine, 'Contextual Security Configuration & Relationship Analyzer'),
            perspectives: getRulePerspectives('CFG-CTX-MIDDLEWARE'),
            userFriendlyExplanation: 'Putting `SecurityMiddleware` lower in the list means earlier middleware responses can skip security headers and HTTPS redirects.',
            technicalExplanation: 'Middleware executed prior to `SecurityMiddleware` can short-circuit requests before transport and header enforcement runs.',
            attackScenario: 'Short-circuited responses miss HSTS, X-Content-Type-Options, and SSL redirect protections.',
            potentialImpact: 'Inconsistent security header coverage across responses.',
            recommendedRemediation: "Move `'django.middleware.security.SecurityMiddleware'` to the first entry in `MIDDLEWARE`.",
            verificationMethod: 'Move `SecurityMiddleware` to index 0 and rescan.',
            references: [{ standard: 'CWE', id: 'CWE-693', label: 'Protection Mechanism Failure' }],
            affectedComponents: ['Django Middleware Stack'],
            configContext: makeConfigContext({
              environment: mod.environment,
              environmentEvidence: mod.environmentReason,
              effectiveConfigConfidence: 'High',
              configCategory: 'middleware_order',
              configRelationshipChain: [...relChainBase, `MIDDLEWARE[${secIdx}] SecurityMiddleware (late)`],
              resolvedValues: { SecurityMiddlewareIndex: String(secIdx) },
              middlewareOrder: mwNames,
              headerStates: { ...headerStates },
              exploitabilityConditions: 'Affects responses short-circuited by earlier middleware entries.',
            }),
          });
        }
      }

      // 6. Explicit weakened headers / HTTPS settings in Python settings
      const xFrame = mod.assignments.get('X_FRAME_OPTIONS');
      if (xFrame?.stringValue && /allowall/i.test(xFrame.stringValue)) {
        headerStates['X-Frame-Options'] = 'weak_configuration';
        emitOnce(`CFG-CTX-HEADERS:xframe:${np}:${xFrame.line}`, {
          ruleId: 'CFG-CTX-HEADERS',
          vulnFamily: 'ctx-weak-x-frame-options',
          sinkKey: `${np}:X_FRAME_OPTIONS@${xFrame.line}`,
          title: `Weak X_FRAME_OPTIONS Setting (${xFrame.stringValue})`,
          description: `\`X_FRAME_OPTIONS = "${xFrame.stringValue}"\` in "${np}:${xFrame.line}" permits arbitrary third-party clickjacking frames.`,
          vulnerabilityCategory: 'Security Header Misconfiguration',
          cweId: 'CWE-1021',
          owaspCategory: 'A05:2021 - Security Misconfiguration',
          severity: 'Medium',
          confidence: 'High',
          verificationStatus: 'Confirmed',
          verificationRationale: `Explicit \`X_FRAME_OPTIONS = "${xFrame.stringValue}"\` detected at ${np}:${xFrame.line}.`,
          engine: 'Contextual Security Configuration & Relationship Analyzer',
          file: np,
          line: xFrame.line,
          evidence: buildCodeEvidence(mod.file, xFrame.line, 'Contextual Security Configuration & Relationship Analyzer'),
          perspectives: getRulePerspectives('CFG-CTX-HEADERS'),
          userFriendlyExplanation: 'Allowing any site to frame your application exposes logged-in users to clickjacking.',
          technicalExplanation: 'Set `X_FRAME_OPTIONS = "DENY"` (or `"SAMEORIGIN"`) alongside CSP `frame-ancestors`.',
          attackScenario: 'An attacker overlays an invisible iframe of the authenticated app on a decoy page.',
          potentialImpact: 'Clickjacking of sensitive user actions.',
          recommendedRemediation: 'Set `X_FRAME_OPTIONS = "DENY"` (or `"SAMEORIGIN"`).',
          verificationMethod: 'Update `X_FRAME_OPTIONS` and inspect response headers.',
          references: [{ standard: 'CWE', id: 'CWE-1021', label: 'Improper Restriction of Rendered UI Layers or Frames' }],
          affectedComponents: ['HTTP Security Headers'],
          configContext: makeConfigContext({
            environment: mod.environment,
            environmentEvidence: mod.environmentReason,
            effectiveConfigConfidence: 'High',
            configCategory: 'security_headers',
            configRelationshipChain: [...relChainBase, 'X_FRAME_OPTIONS -> HTTP Response Header'],
            resolvedValues: { X_FRAME_OPTIONS: xFrame.stringValue },
            headerStates: { ...headerStates, 'X-Frame-Options': 'weak_configuration' },
            exploitabilityConditions: 'Applies unless overridden by a strict CSP `frame-ancestors` header at reverse proxy.',
          }),
        });
      }

      const nosniff = mod.assignments.get('SECURE_CONTENT_TYPE_NOSNIFF');
      if (nosniff && nosniff.boolValue === false) {
        headerStates['X-Content-Type-Options'] = 'weak_configuration';
        emitOnce(`CFG-CTX-HEADERS:nosniff:${np}:${nosniff.line}`, {
          ruleId: 'CFG-CTX-HEADERS',
          vulnFamily: 'ctx-nosniff-disabled',
          sinkKey: `${np}:SECURE_CONTENT_TYPE_NOSNIFF@${nosniff.line}`,
          title: 'X-Content-Type-Options nosniff Explicitly Disabled (SECURE_CONTENT_TYPE_NOSNIFF = False)',
          description: `\`SECURE_CONTENT_TYPE_NOSNIFF = False\` in "${np}:${nosniff.line}" disables Django's \`X-Content-Type-Options: nosniff\` response header.`,
          vulnerabilityCategory: 'Security Header Misconfiguration',
          cweId: 'CWE-693',
          owaspCategory: 'A05:2021 - Security Misconfiguration',
          severity: 'Low',
          confidence: 'High',
          verificationStatus: 'Confirmed',
          verificationRationale: `Explicit \`SECURE_CONTENT_TYPE_NOSNIFF = False\` at ${np}:${nosniff.line}.`,
          engine: 'Contextual Security Configuration & Relationship Analyzer',
          file: np,
          line: nosniff.line,
          evidence: buildCodeEvidence(mod.file, nosniff.line, 'Contextual Security Configuration & Relationship Analyzer'),
          perspectives: getRulePerspectives('CFG-CTX-HEADERS'),
          userFriendlyExplanation: 'Disabling `nosniff` allows browsers to MIME-sniff uploaded or API responses as executable HTML/JavaScript.',
          technicalExplanation: 'Django enables `SECURE_CONTENT_TYPE_NOSNIFF = True` by default; setting it to `False` removes `X-Content-Type-Options: nosniff`.',
          attackScenario: 'An uploaded text/image payload containing HTML is interpreted as executable script by browsers.',
          potentialImpact: 'MIME-confusion XSS.',
          recommendedRemediation: 'Set `SECURE_CONTENT_TYPE_NOSNIFF = True`.',
          verificationMethod: 'Set `SECURE_CONTENT_TYPE_NOSNIFF = True` and verify `X-Content-Type-Options: nosniff` header.',
          references: [{ standard: 'CWE', id: 'CWE-693', label: 'Protection Mechanism Failure' }],
          affectedComponents: ['HTTP Security Headers'],
          configContext: makeConfigContext({
            environment: mod.environment,
            environmentEvidence: mod.environmentReason,
            effectiveConfigConfidence: 'High',
            configCategory: 'security_headers',
            configRelationshipChain: [...relChainBase, 'SECURE_CONTENT_TYPE_NOSNIFF=False -> Response Headers'],
            resolvedValues: { SECURE_CONTENT_TYPE_NOSNIFF: 'False' },
            headerStates: { ...headerStates, 'X-Content-Type-Options': 'weak_configuration' },
            exploitabilityConditions: 'Applies unless reverse proxy explicitly sets `X-Content-Type-Options: nosniff`.',
          }),
        });
      }

      if (mod.environment === 'production') {
        const sslRedir = mod.assignments.get('SECURE_SSL_REDIRECT');
        if (sslRedir && sslRedir.boolValue === false) {
          emitOnce(`CFG-CTX-HTTPS:ssl-redirect:${np}:${sslRedir.line}`, {
            ruleId: 'CFG-CTX-HTTPS',
            vulnFamily: 'ctx-prod-ssl-redirect-disabled',
            sinkKey: `${np}:SECURE_SSL_REDIRECT@${sslRedir.line}`,
            title: 'Production HTTPS Enforcement Disabled (SECURE_SSL_REDIRECT = False)',
            description: `Production configuration "${np}:${sslRedir.line}" explicitly disables \`SECURE_SSL_REDIRECT\`. Unless TLS redirection is strictly enforced at an external reverse proxy/load balancer, HTTP requests may remain unencrypted.`,
            vulnerabilityCategory: 'HTTPS / Transport Security Misconfiguration',
            cweId: 'CWE-319',
            owaspCategory: 'A02:2021 - Cryptographic Failures',
            severity: 'Medium',
            confidence: 'Medium',
            verificationStatus: 'Needs Review',
            verificationRationale: `Explicit \`SECURE_SSL_REDIRECT = False\` in production module ${np}:${sslRedir.line}. Marked Needs Review because TLS termination/redirect may be handled by an external ingress or load balancer.`,
            engine: 'Contextual Security Configuration & Relationship Analyzer',
            file: np,
            line: sslRedir.line,
            evidence: buildCodeEvidence(mod.file, sslRedir.line, 'Contextual Security Configuration & Relationship Analyzer'),
            perspectives: getRulePerspectives('CFG-CTX-HTTPS'),
            userFriendlyExplanation: 'Production settings explicitly disable HTTP-to-HTTPS redirects. Verify whether your reverse proxy enforces HTTPS or enable `SECURE_SSL_REDIRECT = True`.',
            technicalExplanation: 'Without HTTPS redirection in Django or upstream ingress, plaintext HTTP traffic and cookies can be intercepted.',
            attackScenario: 'On-path attackers intercept plaintext HTTP requests before TLS upgrade.',
            potentialImpact: 'Credential and session interception over plaintext HTTP.',
            recommendedRemediation: 'Set `SECURE_SSL_REDIRECT = True` and `SECURE_HSTS_SECONDS = 31536000` (with `SECURE_PROXY_SSL_HEADER` if behind a trusted TLS-terminating proxy).',
            verificationMethod: 'Confirm HTTP requests redirect with 301/308 to HTTPS.',
            references: [{ standard: 'CWE', id: 'CWE-319', label: 'Cleartext Transmission of Sensitive Information' }],
            affectedComponents: ['Production Transport Security'],
            configContext: makeConfigContext({
              environment: 'production',
              environmentEvidence: mod.environmentReason,
              effectiveConfigConfidence: 'Medium',
              configCategory: 'transport_https',
              configRelationshipChain: [...relChainBase, 'SECURE_SSL_REDIRECT=False -> Transport Policy'],
              resolvedValues: { SECURE_SSL_REDIRECT: 'False' },
              headerStates: { ...headerStates },
              exploitabilityConditions: 'Exploitable if upstream load balancer/reverse proxy does not enforce HTTPS redirect.',
            }),
          });
        }
      }

      // 7. Cookie SameSite=None without Secure=True
      const sameSite = mod.assignments.get('SESSION_COOKIE_SAMESITE');
      const sessSecure = mod.assignments.get('SESSION_COOKIE_SECURE');
      if (sameSite?.stringValue?.toLowerCase() === 'none' && (!sessSecure || sessSecure.boolValue === false)) {
        emitOnce(`CFG-CTX-COOKIE:samesite-none:${np}:${sameSite.line}`, {
          ruleId: 'CFG-CTX-COOKIE',
          vulnFamily: 'ctx-cookie-samesite-none-insecure',
          sinkKey: `${np}:SESSION_COOKIE_SAMESITE_NONE@${sameSite.line}`,
          title: 'Session Cookie Uses SameSite=None Without Secure Flag',
          description: `\`SESSION_COOKIE_SAMESITE = "None"\` at "${np}:${sameSite.line}" allows cross-site cookie transmission without enforcing \`SESSION_COOKIE_SECURE = True\`.`,
          vulnerabilityCategory: 'Insecure Cookie Configuration',
          cweId: 'CWE-614',
          owaspCategory: 'A05:2021 - Security Misconfiguration',
          severity: 'Medium',
          confidence: 'High',
          verificationStatus: 'Confirmed',
          verificationRationale: `Verified \`SESSION_COOKIE_SAMESITE = 'None'\` without \`SESSION_COOKIE_SECURE = True\` at ${np}:${sameSite.line}.`,
          engine: 'Contextual Security Configuration & Relationship Analyzer',
          file: np,
          line: sameSite.line,
          evidence: buildCodeEvidence(mod.file, sameSite.line, 'Contextual Security Configuration & Relationship Analyzer'),
          perspectives: getRulePerspectives('CFG-CTX-COOKIE'),
          userFriendlyExplanation: 'Setting `SameSite=None` sends session cookies on cross-site requests; without `Secure=True`, browsers either reject the cookie or expose it over plaintext HTTP.',
          technicalExplanation: 'Cross-site cookies require `Secure=True` and heighten CSRF exposure; prefer `SameSite="Lax"` or `"Strict"` unless cross-site embedding is required.',
          attackScenario: 'Session cookies transmitted cross-site over insecure transport or abused in CSRF attacks.',
          potentialImpact: 'Session exposure and elevated CSRF risk.',
          recommendedRemediation: 'Use `SESSION_COOKIE_SAMESITE = "Lax"` (or `"Strict"`) and set `SESSION_COOKIE_SECURE = True` and `SESSION_COOKIE_HTTPONLY = True`.',
          verificationMethod: 'Inspect `Set-Cookie` headers and confirm `HttpOnly; Secure; SameSite=Lax`.',
          references: [{ standard: 'CWE', id: 'CWE-614', label: 'Sensitive Cookie in HTTPS Session Without Secure Attribute' }],
          affectedComponents: [`${mod.frameworkHint} Session Cookie Configuration`],
          configContext: makeConfigContext({
            environment: mod.environment,
            environmentEvidence: mod.environmentReason,
            effectiveConfigConfidence: 'High',
            configCategory: 'cookie_security',
            configRelationshipChain: [...relChainBase, 'SESSION_COOKIE_SAMESITE=None -> Cross-Site Cookie Transmission'],
            resolvedValues: { SESSION_COOKIE_SAMESITE: 'None', SESSION_COOKIE_SECURE: String(sessSecure?.boolValue ?? 'unset') },
            exploitabilityConditions: 'Applies to all authenticated browser sessions.',
          }),
        });
      }

      // 8. Line-level Python framework calls
      const pyLines = mod.file.content.split(/\r?\n/);
      for (let i = 0; i < pyLines.length; i++) {
        const lineNum = i + 1;
        const line = stripPythonComment(pyLines[i]);
        if (!line.trim()) continue;

        if (/\b(?:FastAPI|Starlette)\s*\([^)]*\bdebug\s*=\s*True\b/.test(line)) {
          emitOnce(`CFG-CTX-DEBUG:asgi:${np}:${lineNum}`, {
            ruleId: 'CFG-CTX-DEBUG',
            vulnFamily: 'ctx-fastapi-debug-true',
            sinkKey: `${np}:asgi-debug@${lineNum}`,
            title: 'FastAPI / Starlette Application Initialized with debug=True',
            description: `ASGI application in "${np}:${lineNum}" sets \`debug=True\`, returning detailed interactive stack traces and local variables in HTTP 500 error responses.`,
            vulnerabilityCategory: 'Security Misconfiguration',
            cweId: 'CWE-489',
            owaspCategory: 'A05:2021 - Security Misconfiguration',
            severity: 'Medium',
            confidence: 'High',
            verificationStatus: mod.environment === 'production' ? 'Confirmed' : 'Strong Evidence',
            verificationRationale: `Detected \`debug=True\` passed directly to ASGI app constructor at ${np}:${lineNum}.`,
            engine: 'Contextual Security Configuration & Relationship Analyzer',
            file: np,
            line: lineNum,
            evidence: buildCodeEvidence(mod.file, lineNum, 'Contextual Security Configuration & Relationship Analyzer'),
            perspectives: getRulePerspectives('CFG-CTX-DEBUG'),
            userFriendlyExplanation: 'Leaving `debug=True` enabled leaks internal source code and stack traces whenever an error occurs.',
            technicalExplanation: 'Starlette/FastAPI `debug=True` renders full HTML/plain tracebacks with local variable values on unhandled exceptions.',
            attackScenario: 'An attacker triggers an exception to harvest internal paths, secrets, and stack frames.',
            potentialImpact: 'Information disclosure aiding targeted exploitation.',
            recommendedRemediation: 'Set `debug=False` (or read from an environment flag defaulting to `False`).',
            remediationExample: { beforeLabel: 'Disable FastAPI debug mode', afterCode: `app = FastAPI(debug=False)` },
            verificationMethod: 'Trigger a 500 error and verify only a generic error message is returned.',
            references: [{ standard: 'CWE', id: 'CWE-489', label: 'Active Debug Code' }],
            affectedComponents: ['FastAPI / Starlette Application'],
            configContext: makeConfigContext({
              environment: mod.environment,
              environmentEvidence: mod.environmentReason,
              effectiveConfigConfidence: 'High',
              configCategory: 'debug_mode',
              configRelationshipChain: [...relChainBase, 'ASGI App Init -> Exception Handler Stack Traces'],
              resolvedValues: { debug: 'True' },
              exploitabilityConditions: 'Triggered on any unhandled HTTP 500 exception.',
            }),
          });
        }

        if (/\bTrustedHostMiddleware\b/.test(line) && /allowed_hosts\s*=\s*\[[^\]]*['"]\*['"]/.test(line)) {
          emitOnce(`CFG-CTX-HOSTS:trusted-host:${np}:${lineNum}`, {
            ruleId: 'CFG-CTX-HOSTS',
            vulnFamily: 'ctx-starlette-trusted-host-wildcard',
            sinkKey: `${np}:TrustedHostMiddleware@${lineNum}`,
            title: 'FastAPI/Starlette TrustedHostMiddleware Configured with Wildcard Host ("*")',
            description: `\`TrustedHostMiddleware\` in "${np}:${lineNum}" allows \`"*"\`, completely neutralizing HTTP Host header validation.`,
            vulnerabilityCategory: 'Security Misconfiguration',
            cweId: 'CWE-644',
            owaspCategory: 'A05:2021 - Security Misconfiguration',
            severity: 'Medium',
            confidence: 'High',
            verificationStatus: 'Confirmed',
            verificationRationale: `Verified \`TrustedHostMiddleware\` with wildcard \`"*"\` in \`allowed_hosts\` at ${np}:${lineNum}.`,
            engine: 'Contextual Security Configuration & Relationship Analyzer',
            file: np,
            line: lineNum,
            evidence: buildCodeEvidence(mod.file, lineNum, 'Contextual Security Configuration & Relationship Analyzer'),
            perspectives: getRulePerspectives('CFG-CTX-HOSTS'),
            userFriendlyExplanation: 'Using `"*"` in `TrustedHostMiddleware` allows attackers to spoof the `Host` header.',
            technicalExplanation: 'Host header spoofing enables password-reset link poisoning and web cache poisoning.',
            attackScenario: 'An attacker sends `Host: evil.com` to poison generated absolute URLs.',
            potentialImpact: 'Account takeover via poisoned reset links or cache poisoning.',
            recommendedRemediation: 'List explicit production domains in `allowed_hosts=["api.example.com"]`.',
            remediationExample: {
              beforeLabel: 'Restrict TrustedHostMiddleware hosts',
              afterCode: `app.add_middleware(TrustedHostMiddleware, allowed_hosts=["api.example.com"])`,
            },
            verificationMethod: 'Send a request with an invalid `Host` header and verify HTTP 400 is returned.',
            references: [{ standard: 'CWE', id: 'CWE-644', label: 'Improper Neutralization of HTTP Headers' }],
            affectedComponents: ['FastAPI / Starlette Middleware'],
            configContext: makeConfigContext({
              environment: mod.environment,
              environmentEvidence: mod.environmentReason,
              effectiveConfigConfidence: 'High',
              configCategory: 'host_validation',
              configRelationshipChain: [...relChainBase, 'TrustedHostMiddleware -> Host Header Check'],
              resolvedValues: { allowed_hosts: '["*"]' },
              exploitabilityConditions: 'Exploitable when upstream proxy forwards arbitrary Host headers.',
            }),
          });
        }

        if (/\bSessionMiddleware\b/.test(line)) {
          const secMatch = line.match(/secret_key\s*=\s*['"]([^'"]+)['"]/);
          if (secMatch && !isLikelyPlaceholderSecret(secMatch[1])) {
            const redacted = redactSecretValue(secMatch[1]);
            emitOnce(`CFG-CTX-SECRET:session-mw:${np}:${lineNum}`, {
              ruleId: 'CFG-CTX-SECRET',
              vulnFamily: 'ctx-starlette-session-secret',
              sinkKey: `${np}:SessionMiddleware:secret@${lineNum}`,
              title: `Hardcoded Secret in Starlette/FastAPI SessionMiddleware (${redacted})`,
              description: `\`SessionMiddleware\` at "${np}:${lineNum}" uses a hardcoded \`secret_key\` (${redacted}), allowing offline session cookie forgery.`,
              vulnerabilityCategory: 'Hardcoded Cryptographic Secret',
              cweId: 'CWE-798',
              owaspCategory: 'A02:2021 - Cryptographic Failures',
              severity: 'High',
              confidence: 'High',
              verificationStatus: 'Confirmed',
              verificationRationale: `Hardcoded \`secret_key\` literal passed to \`SessionMiddleware\` at ${np}:${lineNum}.`,
              engine: 'Contextual Security Configuration & Relationship Analyzer',
              file: np,
              line: lineNum,
              evidence: redactEvidenceSecret(
                buildCodeEvidence(mod.file, lineNum, 'Contextual Security Configuration & Relationship Analyzer', {
                  note: `Secret value redacted (${redacted})`,
                }),
                secMatch[1],
                redacted,
              ),
              perspectives: getRulePerspectives('CFG-CTX-SECRET'),
              userFriendlyExplanation: 'Signing session cookies with a hardcoded secret lets anyone who reads the code forge user sessions.',
              technicalExplanation: 'Starlette `SessionMiddleware` signs cookies with `itsdangerous` using `secret_key`.',
              attackScenario: 'An attacker crafts a forged admin session cookie using the committed secret.',
              potentialImpact: 'Authentication bypass and privilege escalation.',
              recommendedRemediation: 'Load `secret_key` from `os.environ["SESSION_SECRET"]` and set `https_only=True`.',
              verificationMethod: 'Move `secret_key` to an environment variable and rescan.',
              references: [{ standard: 'CWE', id: 'CWE-798', label: 'Use of Hard-coded Credentials' }],
              affectedComponents: ['Starlette/FastAPI SessionMiddleware'],
              configContext: makeConfigContext({
                environment: mod.environment,
                environmentEvidence: mod.environmentReason,
                effectiveConfigConfidence: 'High',
                configCategory: 'secret_management',
                configRelationshipChain: [...relChainBase, 'SessionMiddleware -> Cookie HMAC Signing'],
                resolvedValues: { secret_key: redacted },
                exploitabilityConditions: 'Exploitable by anyone with access to source code or packaged artifacts.',
              }),
            });
          }
          if (/\bhttps_only\s*=\s*False\b/.test(line)) {
            emitOnce(`CFG-CTX-COOKIE:session-mw-https:${np}:${lineNum}`, {
              ruleId: 'CFG-CTX-COOKIE',
              vulnFamily: 'ctx-starlette-session-https-false',
              sinkKey: `${np}:SessionMiddleware:https_only@${lineNum}`,
              title: 'Starlette/FastAPI SessionMiddleware Sets https_only=False',
              description: `\`SessionMiddleware\` at "${np}:${lineNum}" sets \`https_only=False\`, permitting session cookies to be transmitted over unencrypted HTTP.`,
              vulnerabilityCategory: 'Insecure Cookie Configuration',
              cweId: 'CWE-614',
              owaspCategory: 'A05:2021 - Security Misconfiguration',
              severity: 'Medium',
              confidence: 'High',
              verificationStatus: 'Confirmed',
              verificationRationale: `Explicit \`https_only=False\` in \`SessionMiddleware\` at ${np}:${lineNum}.`,
              engine: 'Contextual Security Configuration & Relationship Analyzer',
              file: np,
              line: lineNum,
              evidence: buildCodeEvidence(mod.file, lineNum, 'Contextual Security Configuration & Relationship Analyzer'),
              perspectives: getRulePerspectives('CFG-CTX-COOKIE'),
              userFriendlyExplanation: 'Session cookies without `https_only=True` can be sent over plaintext HTTP and hijacked on untrusted networks.',
              technicalExplanation: '`https_only=False` omits the `Secure` attribute on Starlette session cookies.',
              attackScenario: 'Network attacker intercepts session cookie over plaintext HTTP.',
              potentialImpact: 'Session hijacking.',
              recommendedRemediation: 'Set `https_only=True` and `same_site="lax"` in `SessionMiddleware`.',
              verificationMethod: 'Inspect `Set-Cookie` headers and confirm the `Secure` flag is present.',
              references: [{ standard: 'CWE', id: 'CWE-614', label: 'Sensitive Cookie Without Secure Attribute' }],
              affectedComponents: ['Starlette/FastAPI SessionMiddleware'],
              configContext: makeConfigContext({
                environment: mod.environment,
                environmentEvidence: mod.environmentReason,
                effectiveConfigConfidence: 'High',
                configCategory: 'cookie_security',
                configRelationshipChain: [...relChainBase, 'SessionMiddleware -> Set-Cookie (no Secure flag)'],
                resolvedValues: { https_only: 'False' },
                exploitabilityConditions: 'Exploitable over unencrypted HTTP or downgrade paths.',
              }),
            });
          }
        }

        if (
          /\ballow_origin_regex\s*=\s*r?['"]\.\*['"]/.test(line) &&
          /allow_credentials\s*=\s*True/.test(pyLines.slice(Math.max(0, i - 3), i + 4).join(' '))
        ) {
          emitOnce(`CFG-CTX-CORS:regex:${np}:${lineNum}`, {
            ruleId: 'CFG-CTX-CORS',
            vulnFamily: 'ctx-fastapi-cors-regex-wildcard',
            sinkKey: `${np}:CORSMiddleware:regex@${lineNum}`,
            title: 'FastAPI CORSMiddleware Matches All Origins via Regex (".*") with Credentials',
            description: `\`allow_origin_regex=".*"\` combined with \`allow_credentials=True\` at "${np}:${lineNum}" reflects any caller's \`Origin\` header as trusted with credentials.`,
            vulnerabilityCategory: 'CORS Misconfiguration',
            cweId: 'CWE-942',
            owaspCategory: 'A05:2021 - Security Misconfiguration',
            severity: 'High',
            confidence: 'High',
            verificationStatus: 'Confirmed',
            verificationRationale: `Detected wildcard \`allow_origin_regex=".*"\` paired with \`allow_credentials=True\` at ${np}:${lineNum}.`,
            engine: 'Contextual Security Configuration & Relationship Analyzer',
            file: np,
            line: lineNum,
            evidence: buildCodeEvidence(mod.file, lineNum, 'Contextual Security Configuration & Relationship Analyzer'),
            perspectives: getRulePerspectives('CFG-CTX-CORS'),
            userFriendlyExplanation: 'Matching every origin with `".*"` while allowing credentials lets any malicious website read authenticated API responses.',
            technicalExplanation: 'Starlette reflects the incoming `Origin` header whenever `allow_origin_regex` matches, bypassing the browser `*` + credentials safeguard.',
            attackScenario: 'A malicious page makes `fetch(..., { credentials: "include" })` and reads sensitive user data.',
            potentialImpact: 'Cross-origin authenticated data theft.',
            recommendedRemediation: 'Replace `allow_origin_regex=".*"` with an explicit `allow_origins=["https://app.example.com"]` list.',
            verificationMethod: 'Send a cross-origin request with `Origin: https://evil.example` and verify `Access-Control-Allow-Origin` is not reflected.',
            references: [{ standard: 'CWE', id: 'CWE-942', label: 'Permissive Cross-domain Policy' }],
            affectedComponents: ['FastAPI CORSMiddleware'],
            configContext: makeConfigContext({
              environment: mod.environment,
              environmentEvidence: mod.environmentReason,
              effectiveConfigConfidence: 'High',
              configCategory: 'cors_policy',
              configRelationshipChain: [...relChainBase, 'CORSMiddleware -> Arbitrary Origin Reflection + Credentials'],
              resolvedValues: { allow_origin_regex: '.*', allow_credentials: 'True' },
              exploitabilityConditions: 'Exploitable from any malicious website when a victim holds an active session.',
            }),
          });
        }

        const setCookieMatch = line.match(/\.set_cookie\s*\(\s*['"]([^'"]+)['"]([^)]*)\)/);
        if (setCookieMatch && /(?:session|sid|token|auth|jwt|access|refresh|csrf)/i.test(setCookieMatch[1])) {
          const cookieName = setCookieMatch[1];
          const argsTxt = setCookieMatch[2];
          const insecureFlags: string[] = [];
          if (/\bhttponly\s*=\s*False\b/i.test(argsTxt)) insecureFlags.push('httponly=False');
          if (/\bsecure\s*=\s*False\b/i.test(argsTxt)) insecureFlags.push('secure=False');
          if (/samesite\s*=\s*['"]none['"]/i.test(argsTxt) && !/\bsecure\s*=\s*True\b/i.test(argsTxt)) {
            insecureFlags.push('samesite="None" without secure=True');
          }
          if (insecureFlags.length > 0) {
            emitOnce(`CFG-CTX-COOKIE:set-cookie:${np}:${lineNum}`, {
              ruleId: 'CFG-CTX-COOKIE',
              vulnFamily: 'ctx-python-set-cookie-insecure',
              sinkKey: `${np}:set_cookie:${cookieName}@${lineNum}`,
              title: `Insecure Cookie Attributes on "${cookieName}" (${insecureFlags.join(', ')})`,
              description: `Authentication/session cookie \`${cookieName}\` set at "${np}:${lineNum}" explicitly configures insecure flag(s): ${insecureFlags.join(', ')}.`,
              vulnerabilityCategory: 'Insecure Cookie Configuration',
              cweId: 'CWE-614',
              owaspCategory: 'A05:2021 - Security Misconfiguration',
              severity: insecureFlags.includes('httponly=False') ? 'High' : 'Medium',
              confidence: 'High',
              verificationStatus: 'Confirmed',
              verificationRationale: `Explicit insecure cookie flags (${insecureFlags.join(', ')}) passed to \`set_cookie("${cookieName}", ...)\` at ${np}:${lineNum}.`,
              engine: 'Contextual Security Configuration & Relationship Analyzer',
              file: np,
              line: lineNum,
              evidence: buildCodeEvidence(mod.file, lineNum, 'Contextual Security Configuration & Relationship Analyzer'),
              perspectives: getRulePerspectives('CFG-CTX-COOKIE'),
              userFriendlyExplanation: `Cookie \`${cookieName}\` is configured without proper browser protections (${insecureFlags.join(', ')}), making it easier to steal via XSS or unencrypted traffic.`,
              technicalExplanation: 'Auth/session cookies should set `httponly=True`, `secure=True`, and `samesite="Lax"` (or `"Strict"`).',
              attackScenario: 'An XSS payload reads `document.cookie` or an on-path attacker intercepts the cookie over HTTP.',
              potentialImpact: 'Session hijacking and account compromise.',
              recommendedRemediation: `Set \`httponly=True, secure=True, samesite="Lax"\` when calling \`set_cookie("${cookieName}", ...)\`.`,
              remediationExample: {
                beforeLabel: 'Harden Python session cookie flags',
                afterCode: `resp.set_cookie("${cookieName}", value, httponly=True, secure=True, samesite="Lax")`,
              },
              verificationMethod: 'Inspect `Set-Cookie` header and verify `HttpOnly`, `Secure`, and `SameSite=Lax` flags.',
              references: [
                { standard: 'CWE', id: 'CWE-614', label: 'Sensitive Cookie Without Secure Attribute' },
                { standard: 'CWE', id: 'CWE-1004', label: 'Sensitive Cookie Without HttpOnly Flag' },
              ],
              affectedComponents: [`Cookie: ${cookieName}`],
              configContext: makeConfigContext({
                environment: mod.environment,
                environmentEvidence: mod.environmentReason,
                effectiveConfigConfidence: 'High',
                configCategory: 'cookie_security',
                configRelationshipChain: [...relChainBase, `Response.set_cookie(${cookieName}) -> Browser Cookie Jar`],
                resolvedValues: { [cookieName]: insecureFlags.join(', ') },
                exploitabilityConditions: 'Applies whenever this cookie is issued to a browser.',
              }),
            });
          }
        }
      }
    }
  }

  // ── Phase D: JavaScript / TypeScript Contextual Configuration Checks ──────
  if (activateJsTs) {
    for (const mod of modulesByPath.values()) {
      if (mod.ecosystem !== 'js_ts' || mod.environment === 'testing' || mod.parseFailed) continue;
      const np = normalizePath(mod.file.path);
      const isDevOnlyWithProdSplit = mod.environment === 'development' && prodJsModules.length > 0;
      if (isDevOnlyWithProdSplit) continue;

      const ast = parseSourceAst(mod.file.content, mod.file.path);
      if (!ast) continue;
      const src = mod.file.content;

      const relChainBase = [`Config/App (${np})`];
      contextByFile.set(
        np,
        makeConfigContext({
          environment: mod.environment,
          environmentEvidence: mod.environmentReason,
          effectiveConfigConfidence: mod.environment === 'production' ? 'High' : 'Medium',
          configCategory: 'debug_mode',
          configRelationshipChain: relChainBase,
          resolvedValues: {},
          importedConfigSources: [...mod.importsFrom],
          headerStates: { ...headerStates },
          exploitabilityConditions:
            mod.environment === 'production'
              ? 'Applies directly to production Node.js/Express runtime.'
              : 'Depends on runtime deployment environment and upstream reverse proxy.',
        }),
      );

      // 1. Cross-file inherited unsafe JS/TS config in production file
      if (mod.environment === 'production' && mod.importsFrom.length > 0) {
        for (const checkKey of ['debug', 'corsorigin', 'cookiesecure']) {
          if (mod.assignments.has(checkKey)) continue;
          const resolved = resolveEffectiveSetting(np, checkKey, modulesByPath);
          if (!resolved) continue;
          const eff = resolved.effectiveValue;
          const isUnsafe =
            (checkKey === 'debug' && eff.boolValue === true) ||
            (checkKey === 'corsorigin' && eff.stringValue === '*') ||
            (checkKey === 'cookiesecure' && eff.boolValue === false);
          if (isUnsafe) {
            crossFileOverridesResolved++;
            relationshipsTraced++;
            const ruleId =
              checkKey === 'debug'
                ? 'CFG-CTX-DEBUG'
                : checkKey === 'corsorigin'
                  ? 'CFG-CTX-CORS'
                  : 'CFG-CTX-COOKIE';
            const cat: SecurityConfigContextMetadata['configCategory'] =
              checkKey === 'debug'
                ? 'debug_mode'
                : checkKey === 'corsorigin'
                  ? 'cors_policy'
                  : 'cookie_security';
            emitOnce(`${ruleId}:js-inherited:${np}:${checkKey}`, {
              ruleId,
              vulnFamily: `ctx-js-inherited-${checkKey}`,
              sinkKey: `${np}:inherited:${checkKey}`,
              title: `Production JS/TS Config Inherits Unsafe \`${checkKey}\` from ${eff.file}`,
              description: `Production configuration "${np}" inherits \`${checkKey} = ${eff.rawValue}\` from "${eff.file}:${eff.line}" without overriding it.`,
              vulnerabilityCategory: 'Contextual Security Misconfiguration',
              cweId: checkKey === 'debug' ? 'CWE-489' : checkKey === 'corsorigin' ? 'CWE-942' : 'CWE-614',
              owaspCategory: 'A05:2021 - Security Misconfiguration',
              severity: 'Medium',
              confidence: 'High',
              verificationStatus: 'Confirmed',
              verificationRationale: `Cross-file JS/TS config resolution traced \`${checkKey}\` from ${eff.file}:${eff.line} into ${np} without override.`,
              engine: 'Contextual Security Configuration & Relationship Analyzer',
              file: np,
              line: 1,
              evidence: buildCodeEvidence(mod.file, 1, 'Contextual Security Configuration & Relationship Analyzer'),
              perspectives: getRulePerspectives(ruleId),
              userFriendlyExplanation: `Your production configuration inherits an unsafe \`${checkKey}\` setting from a shared base config file.`,
              technicalExplanation: `Override chain: ${resolved.overrideChain.join(' -> ')} -> ${np} (inherited).`,
              attackScenario: 'Production services run with development-grade debug/CORS/cookie settings.',
              potentialImpact: 'Weakened production security posture.',
              recommendedRemediation: `Explicitly override \`${checkKey}\` with a hardened value in ${np}.`,
              verificationMethod: `Override \`${checkKey}\` in ${np} and rescan.`,
              references: [{ standard: 'OWASP', id: 'A05:2021', label: 'Security Misconfiguration' }],
              affectedComponents: ['Node.js / Express Production Configuration'],
              configContext: makeConfigContext({
                environment: 'production',
                environmentEvidence: mod.environmentReason,
                effectiveConfigConfidence: 'High',
                configCategory: cat,
                configRelationshipChain: [...relChainBase, ...resolved.overrideChain, `${np} (not overridden)`],
                resolvedValues: { [checkKey]: eff.rawValue },
                importedConfigSources: resolved.importedSources,
                exploitabilityConditions: `Applies directly when ${np} is loaded in production.`,
              }),
            });
          }
        }
      }

      let firstRouteLine = Number.MAX_SAFE_INTEGER;
      let firstRouteDesc = '';
      const lateSecurityMiddleware: { name: string; line: number }[] = [];

      walkAst(ast, (node) => {
        if (node.type === 'LogicalExpression' && (node.operator === '||' || node.operator === '??')) {
          const leftTxt = nodeText(src, node.left as AstNode);
          const rightStr = getStringValue(node.right as AstNode);
          if (
            rightStr &&
            /process\.env\.(?:[A-Z0-9_]*(?:SECRET|SIGNING_KEY|PRIVATE_KEY|TOKEN_KEY|SESSION_KEY|JWT_KEY|COOKIE_KEY|API_SECRET))/i.test(
              leftTxt,
            ) &&
            !isLikelyPlaceholderSecret(rightStr)
          ) {
            const line = nodeLine(node);
            const redacted = redactSecretValue(rightStr);
            const envVar = leftTxt.match(/process\.env\.([A-Z0-9_]+)/i)?.[1] || 'SECRET';
            emitOnce(`CFG-CTX-SECRET:js-fallback:${np}:${line}`, {
              ruleId: 'CFG-CTX-SECRET',
              vulnFamily: 'ctx-js-weak-secret-fallback',
              sinkKey: `${np}:env-fallback:${envVar}@${line}`,
              title: `Unsafe Hardcoded Fallback for ${envVar} (${redacted})`,
              description: `\`${leftTxt} ${String(node.operator)} ...\` at "${np}:${line}" falls back to a hardcoded secret (${redacted}). If \`${envVar}\` is omitted in deployment, tokens or sessions are signed with a publicly known fallback key.`,
              vulnerabilityCategory: 'Hardcoded Cryptographic Secret',
              cweId: 'CWE-798',
              owaspCategory: 'A02:2021 - Cryptographic Failures',
              severity: 'High',
              confidence: 'High',
              verificationStatus: 'Confirmed',
              verificationRationale: `Babel AST verified \`${leftTxt}\` falls back to a hardcoded non-placeholder string (${redacted}) at ${np}:${line}.`,
              engine: 'Contextual Security Configuration & Relationship Analyzer',
              file: np,
              line,
              evidence: redactEvidenceSecret(
                buildCodeEvidence(mod.file, line, 'Contextual Security Configuration & Relationship Analyzer', {
                  note: `Fallback secret redacted (${redacted})`,
                }),
                rightStr,
                redacted,
              ),
              perspectives: getRulePerspectives('CFG-CTX-SECRET'),
              userFriendlyExplanation: `If the \`${envVar}\` environment variable is missing, your app silently falls back to a hardcoded secret stored in source code.`,
              technicalExplanation: 'Silent hardcoded secret fallbacks mask deployment misconfigurations and allow offline token/session forgery.',
              attackScenario: 'A production container starts without the env var set; an attacker signs valid admin JWTs using the fallback string from the repository.',
              potentialImpact: 'Authentication bypass and session/JWT forgery.',
              recommendedRemediation: `Remove the hardcoded fallback and fail closed at startup if \`process.env.${envVar}\` is missing or shorter than 32 bytes.`,
              remediationExample: {
                beforeLabel: 'Fail-closed Node.js secret loading',
                afterCode: `const ${envVar} = process.env.${envVar};\nif (!${envVar}) throw new Error('Missing required ${envVar}');`,
              },
              verificationMethod: `Remove the fallback literal for \`${envVar}\` and rescan.`,
              references: [
                { standard: 'CWE', id: 'CWE-798', label: 'Use of Hard-coded Credentials' },
                { standard: 'OWASP', id: 'A02:2021', label: 'Cryptographic Failures' },
              ],
              affectedComponents: [`Secret Configuration (${envVar})`],
              configContext: makeConfigContext({
                environment: mod.environment,
                environmentEvidence: mod.environmentReason,
                effectiveConfigConfidence: 'High',
                configCategory: 'secret_management',
                configRelationshipChain: [...relChainBase, `process.env.${envVar} fallback -> Token/Session Signing`],
                resolvedValues: { [envVar]: `env(${envVar}) || ${redacted}` },
                exploitabilityConditions: `Exploitable whenever process.env.${envVar} is undefined or empty at startup.`,
              }),
            });
          }
        }

        if (node.type !== 'CallExpression') return;
        const callee = node.callee as AstNode | undefined;
        const args = (node.arguments as AstNode[] | undefined) || [];
        const calleeText = nodeText(src, callee);
        const methodName = callee?.type === 'MemberExpression' ? getMemberName(callee) : null;
        const line = nodeLine(node);

        if (
          callee?.type === 'MemberExpression' &&
          methodName &&
          ['get', 'post', 'put', 'patch', 'delete'].includes(methodName) &&
          args.length >= 2
        ) {
          const routePath = getStringValue(args[0]);
          if (routePath && routePath.startsWith('/')) {
            if (line < firstRouteLine) {
              firstRouteLine = line;
              firstRouteDesc = `${methodName.toUpperCase()} ${routePath}`;
            }
            const handlerTxt = nodeText(src, args[args.length - 1]);
            if (
              /^\/_?debug\b|^\/debug\/|^\/__debug/i.test(routePath) &&
              /\bprocess\.env\b|\bconfig\b|\berr\.stack\b/i.test(handlerTxt)
            ) {
              emitOnce(`CFG-CTX-DEBUG:route:${np}:${line}`, {
                ruleId: 'CFG-CTX-DEBUG',
                vulnFamily: 'ctx-express-debug-endpoint',
                sinkKey: `${np}:debug-route:${routePath}@${line}`,
                title: `Exposed Debug Endpoint (${methodName.toUpperCase()} ${routePath}) Leaks Runtime Configuration`,
                description: `Route \`${methodName.toUpperCase()} ${routePath}\` at "${np}:${line}" returns internal environment variables or configuration details.`,
                vulnerabilityCategory: 'Debug / Information Exposure',
                cweId: 'CWE-489',
                owaspCategory: 'A05:2021 - Security Misconfiguration',
                severity: 'High',
                confidence: 'High',
                verificationStatus: 'Strong Evidence',
                verificationRationale: `Detected debug route \`${routePath}\` serializing runtime env/config at ${np}:${line}.`,
                engine: 'Contextual Security Configuration & Relationship Analyzer',
                file: np,
                line,
                evidence: buildCodeEvidence(mod.file, line, 'Contextual Security Configuration & Relationship Analyzer'),
                perspectives: getRulePerspectives('CFG-CTX-DEBUG'),
                userFriendlyExplanation: 'A debug route exposes environment variables or internal server configuration to HTTP callers.',
                technicalExplanation: 'Exposing `process.env` or runtime configuration objects leaks database credentials, API keys, and signing secrets.',
                attackScenario: `An unauthenticated caller requests \`${routePath}\` and extracts secrets from \`process.env\`.`,
                potentialImpact: 'Credential and secret disclosure.',
                recommendedRemediation: 'Remove debug routes from production builds or gate them strictly behind `NODE_ENV === "development"` and admin auth.',
                verificationMethod: `Confirm \`${routePath}\` returns 404 in production and rescan.`,
                references: [{ standard: 'CWE', id: 'CWE-489', label: 'Active Debug Code' }],
                affectedComponents: [`Route: ${methodName.toUpperCase()} ${routePath}`],
                configContext: makeConfigContext({
                  environment: mod.environment,
                  environmentEvidence: mod.environmentReason,
                  effectiveConfigConfidence: 'High',
                  configCategory: 'debug_mode',
                  configRelationshipChain: [...relChainBase, `Route ${routePath} -> Runtime Env/Config Response`],
                  resolvedValues: { debugRoute: routePath },
                  exploitabilityConditions: 'Exploitable if this route is reachable in staging or production.',
                }),
              });
            }
          }
        }

        if (methodName === 'use' && args.length >= 1) {
          middlewareStacksAnalyzed++;
          const argTxt = args.map((a) => nodeText(src, a)).join(' ');
          // `app.use('/api/x', cors(), handler)` belongs to that path; the order of whole-app middleware is what matters.
          const wholeApp = !/^(?:StringLiteral|TemplateLiteral|ArrayExpression|RegExpLiteral)$/.test(args[0].type);
          if (!wholeApp) {
            // Nothing to order.
          } else if (/\bhelmet\s*\(/.test(argTxt) && line > firstRouteLine) {
            lateSecurityMiddleware.push({ name: 'helmet()', line });
          } else if (/\bcors\s*\(/.test(argTxt) && line > firstRouteLine) {
            lateSecurityMiddleware.push({ name: 'cors()', line });
          }
        }

        if (methodName === 'set' && args.length >= 2) {
          const settingName = getStringValue(args[0]);
          if (settingName === 'trust proxy' && args[1]?.type === 'BooleanLiteral' && args[1].value === true) {
            emitOnce(`CFG-CTX-PROXY:trust-proxy:${np}:${line}`, {
              ruleId: 'CFG-CTX-PROXY',
              vulnFamily: 'ctx-express-trust-proxy-true',
              sinkKey: `${np}:trust-proxy-true@${line}`,
              title: "Overly Broad Express Proxy Trust (app.set('trust proxy', true))",
              description: `\`app.set('trust proxy', true)\` at "${np}:${line}" trusts all proxy hops unconditionally, allowing any client to spoof \`req.ip\` and \`req.protocol\` via forged \`X-Forwarded-For\` / \`X-Forwarded-Proto\` headers.`,
              vulnerabilityCategory: 'Reverse Proxy Trust Misconfiguration',
              cweId: 'CWE-348',
              owaspCategory: 'A05:2021 - Security Misconfiguration',
              severity: 'Medium',
              confidence: 'High',
              verificationStatus: 'Confirmed',
              verificationRationale: `Babel AST confirmed \`app.set('trust proxy', true)\` at ${np}:${line}.`,
              engine: 'Contextual Security Configuration & Relationship Analyzer',
              file: np,
              line,
              evidence: buildCodeEvidence(mod.file, line, 'Contextual Security Configuration & Relationship Analyzer'),
              perspectives: getRulePerspectives('CFG-CTX-PROXY'),
              userFriendlyExplanation: 'Trusting every proxy hop lets attackers spoof their IP address with a fake `X-Forwarded-For` header, bypassing IP-based rate limits and allowlists.',
              technicalExplanation: 'Express `trust proxy: true` accepts the left-most `X-Forwarded-For` value from any client instead of bounding trust to the exact number of reverse proxies (e.g. `1`) or trusted CIDR subnets.',
              attackScenario: 'An attacker rotates `X-Forwarded-For` headers on every request to bypass login brute-force rate limiting.',
              potentialImpact: 'Rate-limit bypass, IP allowlist bypass, and audit log spoofing.',
              recommendedRemediation: "Configure an explicit hop count (`app.set('trust proxy', 1)`) or trusted subnet list (`'loopback'`) instead of boolean `true`.",
              remediationExample: { beforeLabel: 'Bounded Express proxy hop trust', afterCode: `app.set('trust proxy', 1);` },
              verificationMethod: "Update `'trust proxy'` to an explicit hop count or trusted subnet and rescan.",
              references: [{ standard: 'CWE', id: 'CWE-348', label: 'Use of Less Trusted Source' }],
              affectedComponents: ['Express Proxy Trust Configuration'],
              configContext: makeConfigContext({
                environment: mod.environment,
                environmentEvidence: mod.environmentReason,
                effectiveConfigConfidence: 'High',
                configCategory: 'proxy_trust',
                configRelationshipChain: [...relChainBase, 'X-Forwarded-For -> req.ip / rate limiter'],
                resolvedValues: { 'trust proxy': 'true (all hops)' },
                exploitabilityConditions: 'Exploitable by any client sending a forged X-Forwarded-For header.',
              }),
            });
          }
        }

        if (calleeText === 'cors' || calleeText.endsWith('.cors')) {
          const opt = args[0];
          if (opt && opt.type === 'ObjectExpression') {
            const props = (opt.properties as AstNode[] | undefined) || [];
            let originProp: AstNode | undefined;
            let credsTrue = false;
            for (const p of props) {
              if (p.type !== 'ObjectProperty') continue;
              const k = (p.key as AstNode | undefined)?.name || getStringValue(p.key as AstNode);
              if (k === 'origin') originProp = p.value as AstNode;
              if (
                k === 'credentials' &&
                (p.value as AstNode)?.type === 'BooleanLiteral' &&
                (p.value as AstNode).value === true
              ) {
                credsTrue = true;
              }
            }
            if (credsTrue && originProp) {
              const originTxt = nodeText(src, originProp);
              let corsReason: string | null = null;
              let corsTitle = '';
              if (originProp.type === 'BooleanLiteral' && originProp.value === true) {
                corsReason = '`origin: true` reflects any arbitrary caller Origin header verbatim when `credentials: true` is enabled.';
                corsTitle = 'Permissive Express CORS Reflects Arbitrary Origin (origin: true + credentials: true)';
              } else if (
                (originProp.type === 'ArrowFunctionExpression' || originProp.type === 'FunctionExpression') &&
                /cb\s*\(\s*null\s*,\s*true\s*\)|callback\s*\(\s*null\s*,\s*true\s*\)/.test(originTxt) &&
                !/allowed|allowlist|whitelist|includes|===|new\s+Set/i.test(originTxt)
              ) {
                corsReason = 'CORS origin callback unconditionally invokes `callback(null, true)` with `credentials: true`.';
                corsTitle = 'Unconditional CORS Origin Callback Allows All Origins with Credentials';
              } else if (
                (originProp.type === 'ArrowFunctionExpression' || originProp.type === 'FunctionExpression') &&
                /\.(?:includes|indexOf|startsWith|endsWith)\s*\(\s*['"][^'"]+['"]\s*\)/.test(originTxt) &&
                !/new\s+URL\s*\(/.test(originTxt)
              ) {
                corsReason =
                  'CORS origin callback validates origin using substring/prefix matching (`.includes()` / `.startsWith()` / `.endsWith()`), which is trivially bypassed by attacker domains like `https://example.com.evil.test` or `https://evil-example.com`.';
                corsTitle = 'Bypassable Substring CORS Origin Validation Combined with Credentials';
              }
              if (corsReason) {
                emitOnce(`CFG-CTX-CORS:express:${np}:${line}`, {
                  ruleId: 'CFG-CTX-CORS',
                  vulnFamily: 'ctx-express-cors-bypass',
                  sinkKey: `${np}:cors-ctx@${line}`,
                  title: corsTitle,
                  description: `${corsReason} (at "${np}:${line}").`,
                  vulnerabilityCategory: 'CORS Misconfiguration',
                  cweId: 'CWE-942',
                  owaspCategory: 'A05:2021 - Security Misconfiguration',
                  severity: 'High',
                  confidence: 'High',
                  verificationStatus: 'Confirmed',
                  verificationRationale: `Babel AST verified unsafe CORS origin reflection/validation paired with \`credentials: true\` at ${np}:${line}.`,
                  engine: 'Contextual Security Configuration & Relationship Analyzer',
                  file: np,
                  line,
                  evidence: buildCodeEvidence(mod.file, line, 'Contextual Security Configuration & Relationship Analyzer'),
                  perspectives: getRulePerspectives('CFG-CTX-CORS'),
                  userFriendlyExplanation:
                    'Your CORS middleware trusts arbitrary or spoofable websites while sending authentication cookies/credentials, letting malicious pages read private API data.',
                  technicalExplanation: corsReason,
                  attackScenario:
                    'An attacker hosts a page on a crafted domain (e.g. `https://trusted.com.attacker.tld`) and issues credentialed `fetch()` requests to read authenticated responses.',
                  potentialImpact: 'Cross-origin theft of authenticated user data and tokens.',
                  recommendedRemediation:
                    'Validate origins using exact membership in an explicit allowlist `Set` of full origins (`https://app.example.com`) instead of `origin: true` or substring matching.',
                  remediationExample: {
                    beforeLabel: 'Strict exact-match CORS allowlist',
                    afterCode: `const ALLOWED_ORIGINS = new Set(['https://app.example.com']);\napp.use(cors({ origin: (origin, cb) => cb(null, !origin || ALLOWED_ORIGINS.has(origin)), credentials: true }));`,
                  },
                  verificationMethod: 'Test with `Origin: https://evil.example` and verify no ACAO header is returned.',
                  references: [{ standard: 'CWE', id: 'CWE-942', label: 'Permissive Cross-domain Policy' }],
                  affectedComponents: ['Express CORS Middleware'],
                  configContext: makeConfigContext({
                    environment: mod.environment,
                    environmentEvidence: mod.environmentReason,
                    effectiveConfigConfidence: 'High',
                    configCategory: 'cors_policy',
                    configRelationshipChain: [...relChainBase, 'CORS Middleware -> Access-Control-Allow-Origin + Credentials'],
                    resolvedValues: { origin: originTxt.slice(0, 100), credentials: 'true' },
                    exploitabilityConditions: 'Exploitable cross-origin when victim holds an authenticated cookie/session.',
                  }),
                });
              }
            }
          }
        }

        if (/^(?:session|expressSession|require\(\s*['"]express-session['"]\s*\))$/.test(calleeText)) {
          const opt = args[0];
          if (opt && opt.type === 'ObjectExpression') {
            const props = (opt.properties as AstNode[] | undefined) || [];
            for (const p of props) {
              if (p.type !== 'ObjectProperty') continue;
              const k = (p.key as AstNode | undefined)?.name || getStringValue(p.key as AstNode);
              const v = p.value as AstNode | undefined;
              if (k === 'secret') {
                const litSecret = getStringValue(v);
                if (litSecret && !isLikelyPlaceholderSecret(litSecret)) {
                  const redacted = redactSecretValue(litSecret);
                  emitOnce(`CFG-CTX-SECRET:express-session:${np}:${nodeLine(p)}`, {
                    ruleId: 'CFG-CTX-SECRET',
                    vulnFamily: 'ctx-express-session-hardcoded-secret',
                    sinkKey: `${np}:session-secret@${nodeLine(p)}`,
                    title: `Hardcoded Secret in express-session Configuration (${redacted})`,
                    description: `\`express-session\` at "${np}:${nodeLine(p)}" configures a hardcoded signing secret (${redacted}).`,
                    vulnerabilityCategory: 'Hardcoded Cryptographic Secret',
                    cweId: 'CWE-798',
                    owaspCategory: 'A02:2021 - Cryptographic Failures',
                    severity: 'High',
                    confidence: 'High',
                    verificationStatus: 'Confirmed',
                    verificationRationale: `Babel AST verified hardcoded literal \`secret\` in \`express-session\` options at ${np}:${nodeLine(p)}.`,
                    engine: 'Contextual Security Configuration & Relationship Analyzer',
                    file: np,
                    line: nodeLine(p),
                    evidence: redactEvidenceSecret(
                      buildCodeEvidence(mod.file, nodeLine(p), 'Contextual Security Configuration & Relationship Analyzer', {
                        note: `Secret value redacted (${redacted})`,
                      }),
                      litSecret,
                      redacted,
                    ),
                    perspectives: getRulePerspectives('CFG-CTX-SECRET'),
                    userFriendlyExplanation: 'Signing Express session cookies with a hardcoded string lets attackers forge session IDs.',
                    technicalExplanation: 'Load `express-session` secret from a high-entropy environment variable.',
                    attackScenario: 'Attacker signs forged session cookies offline using the committed secret.',
                    potentialImpact: 'Session forgery and account takeover.',
                    recommendedRemediation: 'Read `secret` from a required environment variable (`process.env.SESSION_SECRET`) without a hardcoded fallback.',
                    verificationMethod: 'Replace hardcoded secret with a required environment variable and rescan.',
                    references: [{ standard: 'CWE', id: 'CWE-798', label: 'Use of Hard-coded Credentials' }],
                    affectedComponents: ['express-session Middleware'],
                    configContext: makeConfigContext({
                      environment: mod.environment,
                      environmentEvidence: mod.environmentReason,
                      effectiveConfigConfidence: 'High',
                      configCategory: 'secret_management',
                      configRelationshipChain: [...relChainBase, 'express-session -> Cookie Signature'],
                      resolvedValues: { secret: redacted },
                      exploitabilityConditions: 'Exploitable by anyone with access to source code.',
                    }),
                  });
                }
              }
              if (k === 'cookie' && v?.type === 'ObjectExpression') {
                const cProps = (v.properties as AstNode[] | undefined) || [];
                let httpOnlyFalse = false;
                let secureFalse = false;
                let sameSiteNone = false;
                for (const cp of cProps) {
                  if (cp.type !== 'ObjectProperty') continue;
                  const ck = (cp.key as AstNode | undefined)?.name || getStringValue(cp.key as AstNode);
                  const cv = cp.value as AstNode | undefined;
                  if (ck === 'httpOnly' && cv?.type === 'BooleanLiteral' && cv.value === false) httpOnlyFalse = true;
                  if (ck === 'secure' && cv?.type === 'BooleanLiteral' && cv.value === false) secureFalse = true;
                  if (ck === 'sameSite' && getStringValue(cv)?.toLowerCase() === 'none') sameSiteNone = true;
                }
                const issues: string[] = [];
                if (httpOnlyFalse) issues.push('httpOnly: false');
                if (secureFalse) issues.push('secure: false');
                if (sameSiteNone && secureFalse) issues.push("sameSite: 'none' with secure: false");
                if (issues.length > 0) {
                  const cLine = nodeLine(v);
                  emitOnce(`CFG-CTX-COOKIE:express-session:${np}:${cLine}`, {
                    ruleId: 'CFG-CTX-COOKIE',
                    vulnFamily: 'ctx-express-session-cookie',
                    sinkKey: `${np}:session-cookie@${cLine}`,
                    title: `Insecure express-session Cookie Configuration (${issues.join(', ')})`,
                    description: `\`express-session\` cookie options at "${np}:${cLine}" explicitly set ${issues.join(', ')}.`,
                    vulnerabilityCategory: 'Insecure Cookie Configuration',
                    cweId: 'CWE-614',
                    owaspCategory: 'A05:2021 - Security Misconfiguration',
                    severity: httpOnlyFalse ? 'High' : 'Medium',
                    confidence: 'High',
                    verificationStatus: 'Confirmed',
                    verificationRationale: `Babel AST confirmed explicit ${issues.join(', ')} in \`express-session\` cookie configuration at ${np}:${cLine}.`,
                    engine: 'Contextual Security Configuration & Relationship Analyzer',
                    file: np,
                    line: cLine,
                    evidence: buildCodeEvidence(mod.file, cLine, 'Contextual Security Configuration & Relationship Analyzer'),
                    perspectives: getRulePerspectives('CFG-CTX-COOKIE'),
                    userFriendlyExplanation: 'Weak session cookie flags expose authenticated user sessions to JavaScript theft (XSS) or plaintext network sniffing.',
                    technicalExplanation: 'Configure `express-session` with `cookie: { httpOnly: true, secure: true, sameSite: "lax" }`.',
                    attackScenario: 'Session cookie is exfiltrated via `document.cookie` or intercepted over unencrypted HTTP.',
                    potentialImpact: 'Session hijacking.',
                    recommendedRemediation: 'Set `httpOnly: true`, `secure: true` (or `process.env.NODE_ENV === "production"`), and `sameSite: "lax"`.',
                    remediationExample: {
                      beforeLabel: 'Hardened express-session cookie',
                      afterCode: `cookie: { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax' }`,
                    },
                    verificationMethod: 'Inspect `Set-Cookie` response headers and verify `HttpOnly`, `Secure`, and `SameSite=Lax`.',
                    references: [
                      { standard: 'CWE', id: 'CWE-614', label: 'Sensitive Cookie Without Secure Attribute' },
                      { standard: 'CWE', id: 'CWE-1004', label: 'Sensitive Cookie Without HttpOnly Flag' },
                    ],
                    affectedComponents: ['express-session Cookie'],
                    configContext: makeConfigContext({
                      environment: mod.environment,
                      environmentEvidence: mod.environmentReason,
                      effectiveConfigConfidence: 'High',
                      configCategory: 'cookie_security',
                      configRelationshipChain: [...relChainBase, 'express-session -> Browser Session Cookie'],
                      resolvedValues: { cookie: issues.join(', ') },
                      exploitabilityConditions: 'Applies to all authenticated browser sessions.',
                    }),
                  });
                }
              }
            }
          }
        }
      });

      for (const { line: reflectsOriginLine, wildcard } of credentialedOrigins(ast, src)) {
        emitOnce(`CFG-CTX-CORS:reflected:${np}:${reflectsOriginLine}`, {
          ruleId: 'CFG-CTX-CORS',
          vulnFamily: 'ctx-express-reflected-origin-creds',
          sinkKey: `${np}:reflected-origin@${reflectsOriginLine}`,
          title: wildcard ? 'Wildcard Access-Control-Allow-Origin Combined with Access-Control-Allow-Credentials: true' : 'Reflected Origin Header Combined with Access-Control-Allow-Credentials: true',
          description: wildcard ? `Response handler in "${np}:${reflectsOriginLine}" allows every origin and asks for credentials. Browsers refuse that pair, so credentialed requests fail; the usual "repair" is to reflect the caller's origin.` : `Response handler in "${np}:${reflectsOriginLine}" copies \`req.headers.origin\` directly into \`Access-Control-Allow-Origin\` while enabling \`Access-Control-Allow-Credentials: true\`.`,
          vulnerabilityCategory: 'CORS Misconfiguration',
          cweId: 'CWE-942',
          owaspCategory: 'A05:2021 - Security Misconfiguration',
          severity: wildcard ? 'Medium' : 'High',
          confidence: wildcard ? 'Medium' : 'High',
          verificationStatus: wildcard ? 'Needs Review' : 'Confirmed',
          verificationRationale: wildcard ? `Both headers are set in the same function of ${np}.` : `Babel AST confirmed direct reflection of \`req.headers.origin\` alongside \`Access-Control-Allow-Credentials: true\` in ${np}.`,
          engine: 'Contextual Security Configuration & Relationship Analyzer',
          file: np,
          line: reflectsOriginLine,
          evidence: buildCodeEvidence(mod.file, reflectsOriginLine, 'Contextual Security Configuration & Relationship Analyzer'),
          perspectives: getRulePerspectives('CFG-CTX-CORS'),
          userFriendlyExplanation: 'Echoing the browser’s `Origin` header while allowing credentials grants every website on the internet authenticated access to your API.',
          technicalExplanation: 'Reflecting `req.headers.origin` without allowlist validation bypasses the Same-Origin Policy completely.',
          attackScenario: 'A malicious website fetches authenticated endpoints with `credentials: "include"` and exfiltrates the response body.',
          potentialImpact: 'Cross-origin authenticated account data theft.',
          recommendedRemediation: 'Check `req.headers.origin` against an explicit `Set` of trusted origins before setting `Access-Control-Allow-Origin`.',
          verificationMethod: 'Send a request with `Origin: https://evil.example` and verify `Access-Control-Allow-Origin` is omitted.',
          references: [{ standard: 'CWE', id: 'CWE-942', label: 'Permissive Cross-domain Policy' }],
          affectedComponents: ['Express CORS Response Headers'],
          configContext: makeConfigContext({
            environment: mod.environment,
            environmentEvidence: mod.environmentReason,
            effectiveConfigConfidence: 'High',
            configCategory: 'cors_policy',
            configRelationshipChain: [...relChainBase, 'req.headers.origin -> Access-Control-Allow-Origin + Credentials'],
            resolvedValues: { 'Access-Control-Allow-Origin': 'req.headers.origin', 'Access-Control-Allow-Credentials': 'true' },
            exploitabilityConditions: 'Exploitable cross-origin whenever a victim holds an active cookie session.',
          }),
        });
      }

      for (const lm of lateSecurityMiddleware) {
        emitOnce(`CFG-CTX-MIDDLEWARE:late:${np}:${lm.name}:${lm.line}`, {
          ruleId: 'CFG-CTX-MIDDLEWARE',
          vulnFamily: 'ctx-express-middleware-order',
          sinkKey: `${np}:late-mw:${lm.name}@${lm.line}`,
          title: `Security Middleware \`${lm.name}\` Registered After Route Handler (${firstRouteDesc})`,
          description: `\`app.use(${lm.name})\` at "${np}:${lm.line}" is registered after route \`${firstRouteDesc}\` at line ${firstRouteLine}. Requests matched by earlier routes bypass \`${lm.name}\`.`,
          vulnerabilityCategory: 'Middleware Ordering Misconfiguration',
          cweId: 'CWE-693',
          owaspCategory: 'A05:2021 - Security Misconfiguration',
          severity: 'Medium',
          // A late cors() leaves earlier routes stricter, not weaker.
          confidence: lm.name === 'cors()' ? 'Medium' : 'High',
          verificationStatus: 'Strong Evidence',
          verificationRationale: `Babel AST verified \`${lm.name}\` at line ${lm.line} appears after route handler \`${firstRouteDesc}\` at line ${firstRouteLine}.`,
          engine: 'Contextual Security Configuration & Relationship Analyzer',
          file: np,
          line: lm.line,
          evidence: buildCodeEvidence(mod.file, lm.line, 'Contextual Security Configuration & Relationship Analyzer'),
          perspectives: getRulePerspectives('CFG-CTX-MIDDLEWARE'),
          userFriendlyExplanation: `Express executes middleware in top-to-bottom order. Because \`${lm.name}\` is registered below \`${firstRouteDesc}\`, that route runs without its protections.`,
          technicalExplanation: 'Express dispatches routes and middleware sequentially in registration order.',
          attackScenario: 'Responses from early routes lack Helmet security headers or CORS policy enforcement.',
          potentialImpact: 'Unprotected endpoints bypassing global security middleware.',
          recommendedRemediation: `Move \`app.use(${lm.name})\` above all route registrations in ${np}.`,
          verificationMethod: `Move \`app.use(${lm.name})\` before line ${firstRouteLine} and rescan.`,
          references: [{ standard: 'CWE', id: 'CWE-693', label: 'Protection Mechanism Failure' }],
          affectedComponents: ['Express Middleware Pipeline'],
          configContext: makeConfigContext({
            environment: mod.environment,
            environmentEvidence: mod.environmentReason,
            effectiveConfigConfidence: 'High',
            configCategory: 'middleware_order',
            configRelationshipChain: [...relChainBase, `Route (${firstRouteDesc} @L${firstRouteLine}) precedes ${lm.name} (@L${lm.line})`],
            resolvedValues: { firstRoute: `${firstRouteDesc}@L${firstRouteLine}`, lateMiddleware: `${lm.name}@L${lm.line}` },
            exploitabilityConditions: 'Affects requests handled by routes registered before the security middleware.',
          }),
        });
      }
    }
  }

  const resolutionMs = Math.max(0, Math.round((performance.now() - tResStart) * 100) / 100);
  const totalConfigMs = Math.max(0.1, Math.round((performance.now() - tStart) * 100) / 100);

  const environmentsDetected = Array.from(new Set(Array.from(modulesByPath.values()).map((m) => m.environment)));

  if (unresolvedConfigValues > 0) {
    limitations.push(
      `${unresolvedConfigValues} dynamic configuration loader(s) could not be resolved statically; runtime environment overrides were not evaluated.`,
    );
  }
  if (circularConfigImportsDetected > 0) {
    limitations.push(
      `${circularConfigImportsDetected} circular configuration import cycle(s) detected and safely broken at cycle boundary.`,
    );
  }
  if (configFilesFailed > 0) {
    limitations.push(`${configFilesFailed} configuration file(s) failed syntax parsing and were partially analyzed.`);
  }

  const coverage: ConfigurationCoverageSummary = {
    configFilesDiscovered: candidateFiles.length,
    configFilesAnalyzed: configFilesParsed,
    configFilesFailed,
    environmentsDetected,
    relationshipsTraced,
    crossFileOverridesResolved,
    middlewareStacksAnalyzed,
    headersEvaluated: { ...headerStates },
    unresolvedConfigValues,
    circularConfigImportsDetected,
    budgetExhaustionReasons,
    timingsMs: {
      discoveryMs,
      resolutionMs,
      totalConfigMs,
    },
  };

  const engineRecord: EngineExecutionRecord = {
    id: 'contextual-security-config',
    name: 'Contextual Security Configuration & Relationship Analyzer',
    layer: 'Layer 2 — Contextual Security Configuration',
    status:
      candidateFiles.length === 0
        ? 'skipped'
        : budgetExhaustionReasons.length > 0 || configFilesFailed > 0
          ? 'partial'
          : 'executed',
    filesAnalyzed: configFilesParsed,
    findingsProduced: detections.length,
    durationMs: Math.round(totalConfigMs),
    notes:
      candidateFiles.length === 0
        ? 'No configuration or application startup files matched contextual config scope.'
        : `Analyzed ${configFilesParsed} config/startup file(s), resolved ${crossFileOverridesResolved} cross-file override(s), evaluated ${Object.keys(headerStates).length} core HTTP security headers across ${environmentsDetected.join(', ') || 'unknown'} environment(s).`,
  };

  return {
    detections: detections.filter((d) => d.ruleId !== 'CFG-CTX-SECRET' || !isNotShipped(d.file)),
    supersededSuppressions,
    contextByFile,
    headerStates,
    coverage,
    engineRecord,
    limitations,
  };
}

export function coordinateConfigDetections(
  existingDetections: RawDetection[],
  configResult: SecurityConfigAnalysisResult,
  files: IngestedFile[],
): RawDetection[] {
  const fileMap = new Map(files.map((f) => [normalizePath(f.path), f]));
  const suppressionSet = new Set(
    configResult.supersededSuppressions.map((s) => `${normalizePath(s.file)}::${s.key}`),
  );

  const filteredExisting: RawDetection[] = [];
  const existingConfigSpots = new Set<string>();

  for (const det of existingDetections) {
    const np = normalizePath(det.file);
    if (det.ruleId === 'PY-INSECURE-CONFIG') {
      const sinkKey = det.sinkKey ?? '';
      const keyMatch = sinkKey.startsWith('DEBUG=True')
        ? 'DEBUG'
        : sinkKey.startsWith('ALLOWED_HOSTS')
          ? 'ALLOWED_HOSTS'
          : sinkKey.startsWith('SESSION_COOKIE_SECURE')
            ? 'SESSION_COOKIE_SECURE'
            : sinkKey.startsWith('SESSION_COOKIE_HTTPONLY')
              ? 'SESSION_COOKIE_HTTPONLY'
              : sinkKey.startsWith('CSRF_COOKIE_SECURE')
                ? 'CSRF_COOKIE_SECURE'
                : sinkKey.includes('django-cors')
                  ? 'CORS_ALLOW_ALL_ORIGINS'
                  : '';
      if (keyMatch && suppressionSet.has(`${np}::${keyMatch}`)) {
        continue;
      }

      const fileCtx = configResult.contextByFile.get(np);
      const srcFile = fileMap.get(np);
      const isQuickstartSqlite =
        keyMatch === 'DEBUG' &&
        srcFile &&
        /django\.db\.backends\.sqlite3/.test(srcFile.content) &&
        /Quick-start development settings|unsuitable for production/i.test(srcFile.content);

      const category: SecurityConfigContextMetadata['configCategory'] =
        keyMatch === 'DEBUG'
          ? 'debug_mode'
          : keyMatch === 'ALLOWED_HOSTS'
            ? 'host_validation'
            : keyMatch.includes('COOKIE')
              ? 'cookie_security'
              : sinkKey.includes('cors')
                ? 'cors_policy'
                : 'debug_mode';

      const enriched: RawDetection = {
        ...det,
        ...(isQuickstartSqlite
          ? {
              verificationStatus: 'Strong Evidence' as VerificationStatus,
              verificationRationale: `${det.verificationRationale} Contextual analysis noted this file is loaded by default WSGI without a separate prod settings split, but includes quick-start SQLite indicators and no production deployment manifest — verify whether external deployment overrides DEBUG=False.`,
            }
          : {}),
        configContext:
          det.configContext ||
          (fileCtx
            ? {
                ...fileCtx,
                configCategory: category,
                resolvedValues: { [keyMatch || det.vulnFamily]: det.evidence.snippet.trim().slice(0, 100) },
                ...(isQuickstartSqlite
                  ? {
                      exploitabilityConditions:
                        'Loaded by default WSGI without a separate prod settings file; however, quick-start SQLite comments suggest actual external production deployment settings may override DEBUG externally.',
                    }
                  : {}),
              }
            : undefined),
      };
      filteredExisting.push(enriched);
      existingConfigSpots.add(`${np}:${det.line}:${det.vulnerabilityCategory.toLowerCase()}`);
      continue;
    }

    if (
      det.ruleId.startsWith('BE-SEC-HEADERS') ||
      det.ruleId.startsWith('BE-CORS') ||
      det.ruleId.startsWith('BE-INSECURE-COOKIE') ||
      det.ruleId.startsWith('BE-CSRF')
    ) {
      const fileCtx = configResult.contextByFile.get(np);
      const cat: SecurityConfigContextMetadata['configCategory'] = det.ruleId.startsWith('BE-SEC-HEADERS')
        ? 'security_headers'
        : det.ruleId.startsWith('BE-CORS')
          ? 'cors_policy'
          : det.ruleId.startsWith('BE-INSECURE-COOKIE')
            ? 'cookie_security'
            : 'csrf_config';
      const enriched: RawDetection = {
        ...det,
        configContext:
          det.configContext ||
          (fileCtx
            ? {
                ...fileCtx,
                configCategory: cat,
                resolvedValues: { [det.ruleId]: det.evidence.snippet.trim().slice(0, 100) },
                headerStates: det.ruleId.startsWith('BE-SEC-HEADERS')
                  ? { ...configResult.headerStates }
                  : fileCtx.headerStates,
              }
            : undefined),
      };
      filteredExisting.push(enriched);
      existingConfigSpots.add(`${np}:${det.line}:${det.vulnerabilityCategory.toLowerCase()}`);
      continue;
    }

    filteredExisting.push(det);
  }

  const pySecretSpots = new Set(
    existingDetections.filter((d) => d.ruleId === 'PY-HARDCODED-SECRET').map((d) => `${normalizePath(d.file)}:${d.line}`),
  );
  const merged = [...filteredExisting];
  for (const cdet of configResult.detections) {
    const np = normalizePath(cdet.file);
    const cat = cdet.vulnerabilityCategory.toLowerCase();
    const isDup =
      existingConfigSpots.has(`${np}:${cdet.line}:${cat}`) ||
      existingConfigSpots.has(`${np}:${cdet.line - 1}:${cat}`) ||
      existingConfigSpots.has(`${np}:${cdet.line + 1}:${cat}`);
    if (!isDup && !(cdet.ruleId === 'CFG-CTX-SECRET' && pySecretSpots.has(`${np}:${cdet.line}`))) {
      merged.push(cdet);
    }
  }

  return merged;
}
