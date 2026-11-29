/**
 * Thin JavaScript / TypeScript Language Adapter wrapper for Phase 9.
 *
 * Preserves the mature Phase 1–8 JS/TS scanning pipeline (Layer 2 AST, Layer 3
 * Cross-File Taint + Branch-Sensitive Command Injection + Cross-File Auth/IDOR)
 * byte-for-byte without rewriting or modifying existing JS/TS behavior, while
 * exposing a standardized LanguageAdapterCapabilities descriptor and producing a
 * structured JS/TS LanguageCompletenessReport alongside Python's report.
 */

import type {
  EngineStatus,
  IngestedFile,
  LanguageCompletenessReport,
  ProjectIntelligence,
} from '../../../shared/types';
import type { LanguageAdapterCapabilities } from './languageAdapter';

export interface JsTsLayer3Summary {
  filesParsedSuccessfully: number;
  filesParsedUnsuccessfully: number;
  filesFullyAnalyzed: number;
  filesPartiallyAnalyzed: number;
  modulesResolved: number;
  modulesUnresolved: number;
  functionsAnalyzed: number;
  routesAnalyzed: number;
  crossFileFlowsFollowed: number;
  flowsSkippedDueToBudgets: number;
  unresolvedAuthHelpers: number;
  findingsSuppressedBySanitizer: number;
  budgetExhaustionReasons: string[];
  stageTimingsMs?: Record<string, number>;
}

export const JS_TS_EXTENSIONS = ['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs'];

export const JS_TS_ADAPTER_CAPABILITIES: LanguageAdapterCapabilities = {
  adapterId: 'jsts-adapter',
  languageId: 'javascript_typescript',
  displayName: 'JavaScript / TypeScript',
  fileExtensions: JS_TS_EXTENSIONS,
  manifestFiles: ['package.json', 'package-lock.json', 'pnpm-lock.yaml', 'yarn.lock'],
  supportedLanguageVersion: 'ECMAScript 2024 / TypeScript 5.x (TypeScript Compiler AST)',
  supportedFrameworks: ['Express', 'Next.js', 'React', 'NestJS', 'Fastify', 'Koa', 'Hono', 'Vue', 'Svelte'],
  supportedSourcePatterns: [
    'req.query / req.params / req.body / req.headers / req.cookies / req.files',
    'window.location / document.location / URLSearchParams / postMessage',
    'Next.js route handler & API request inputs',
    'Cross-file module exports, factory functions, and router mounts',
  ],
  supportedSinks: [
    'child_process.exec / execSync / spawn / spawnSync / execFile / execFileSync / fork',
    'SQL & NoSQL queries (pg, mysql2, sqlite3, sequelize, mongoose, mongodb)',
    'fs.* / path.join / res.sendFile / res.download',
    'fetch / axios / http.request / got (SSRF)',
    'innerHTML / dangerouslySetInnerHTML / eval / new Function / vm.runInContext',
    'res.redirect / jwt.decode / crypto weak hashes / cookie & CORS configs',
  ],
  supportedVulnerabilityCategories: [
    'Command Injection',
    'SQL Injection',
    'NoSQL Injection',
    'SSRF',
    'Path Traversal',
    'XSS / DOM Injection',
    'Dynamic Code Execution',
    'Open Redirect',
    'IDOR / BOLA & Authorization Bypass',
    'Authentication & JWT Misconfiguration',
    'Insecure Configuration & Supply Chain',
  ],
  crossFileAnalysis: true,
  unsupportedConstructs: [
    'Dynamic require(variable) or computed import() with non-literal specifiers',
    'Runtime monkey-patching, Proxy traps, and dynamically generated code via eval/new Function',
    'External database row-level security policies and out-of-band IAM/gateway authorization rules',
  ],
};

export function selectJsTsFiles(files: IngestedFile[]): IngestedFile[] {
  return files.filter((f) => {
    const lower = f.path.toLowerCase();
    return JS_TS_EXTENSIONS.some((ext) => lower.endsWith(ext));
  });
}

export function buildJsTsCompletenessReport(params: {
  files: IngestedFile[];
  project: ProjectIntelligence;
  layer3Summary?: JsTsLayer3Summary;
  status: EngineStatus;
}): LanguageCompletenessReport {
  const jsFiles = selectJsTsFiles(params.files);
  const s = params.layer3Summary;
  const detectedFrameworks = params.project.frameworks
    .filter((fw) =>
      ['React', 'Next.js', 'Vue', 'Svelte', 'Express', 'Fastify', 'NestJS', 'Koa', 'Hono', 'Vite'].includes(fw.name),
    )
    .map((fw) => fw.name);

  const parsedOk = s ? s.filesParsedSuccessfully : jsFiles.length;
  const parsedFail = s ? s.filesParsedUnsuccessfully : 0;
  const fullyAnalyzed = s ? s.filesFullyAnalyzed : jsFiles.length;
  const partiallyAnalyzed = s ? s.filesPartiallyAnalyzed : 0;
  const modulesResolved = s ? s.modulesResolved : 0;
  const modulesUnresolved = s ? s.modulesUnresolved : 0;
  const functionsAnalyzed = s ? s.functionsAnalyzed : 0;
  const routesAnalyzed = s ? s.routesAnalyzed : params.project.routes.length;
  const crossFileFlowsFollowed = s ? s.crossFileFlowsFollowed : 0;
  const flowsSkippedDueToBudgets = s ? s.flowsSkippedDueToBudgets : 0;
  const unresolvedAuthHelpers = s ? s.unresolvedAuthHelpers : 0;
  const findingsSuppressedBySanitizer = s ? s.findingsSuppressedBySanitizer : 0;
  const budgetExhaustionReasons = s ? s.budgetExhaustionReasons : [];

  const completenessStatement =
    jsFiles.length === 0
      ? 'No JavaScript or TypeScript source files were present in this repository.'
      : `Analyzed ${parsedOk}/${jsFiles.length} JS/TS file(s) via TypeScript Compiler AST (${modulesResolved} local import(s) resolved, ${modulesUnresolved} unresolved, ${functionsAnalyzed} function(s), ${crossFileFlowsFollowed} cross-file flow(s) traced).`;

  return {
    language: JS_TS_ADAPTER_CAPABILITIES.displayName,
    adapterId: JS_TS_ADAPTER_CAPABILITIES.adapterId,
    status: jsFiles.length === 0 ? 'skipped' : params.status,
    supportedLanguageVersion: JS_TS_ADAPTER_CAPABILITIES.supportedLanguageVersion,
    supportedFrameworks: JS_TS_ADAPTER_CAPABILITIES.supportedFrameworks,
    detectedFrameworks,
    supportedCategories: JS_TS_ADAPTER_CAPABILITIES.supportedVulnerabilityCategories,
    filesDiscovered: jsFiles.length,
    filesParsedSuccessfully: parsedOk,
    filesParsedUnsuccessfully: parsedFail,
    filesFullyAnalyzed: fullyAnalyzed,
    filesPartiallyAnalyzed: partiallyAnalyzed,
    modulesResolved,
    modulesUnresolved,
    functionsAnalyzed,
    routesAnalyzed,
    crossFileFlowsFollowed,
    flowsSkippedDueToBudgets,
    unresolvedAuthHelpers,
    findingsSuppressedBySanitizer,
    unsupportedConstructs: JS_TS_ADAPTER_CAPABILITIES.unsupportedConstructs,
    parserFailures: [],
    budgetExhaustionReasons,
    stageTimingsMs: s?.stageTimingsMs,
    completenessStatement,
  };
}
