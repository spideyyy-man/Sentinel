/**
 * Phase 10 — Dedicated Python Template Security Analyzer (Jinja2 & Django Templates).
 *
 * Designed as an independent template analysis module integrated into the Python language
 * adapter (never assuming templates are Python source files).
 *
 * Capabilities:
 *  1. Template discovery (.html, .htm, .j2, .jinja, .jinja2 under templates/ or referenced by views)
 *  2. Framework & configuration-driven engine identification (Jinja2 vs Django Templates)
 *     and autoescape policy extraction (Flask defaults, Jinja2 Environment, Django TEMPLATES)
 *  3. Resilient bounded template parser (variables, filter pipelines, blocks, extends, includes,
 *     macro imports/calls, autoescape on/off blocks, malformed-template safety, cycle detection)
 *  4. Context-sensitive XSS classification:
 *     - HTML text (autoescaped safe vs |safe / autoescape off / Environment(autoescape=False) / Markup / mark_safe)
 *     - HTML attributes (quoted safe vs unquoted attribute injection)
 *     - URL attributes (href/src/action/formaction — javascript: injection despite HTML autoescaping)
 *     - JavaScript contexts (<script> blocks, inline on*= event handlers — |tojson / |json_script safe)
 *     - CSS contexts (<style> blocks, style= attributes)
 *  5. Cross-file Python view -> helper/service -> template context -> template/partial/macro sink
 *     data-flow tracing with both Python source and template sink evidence
 *  6. Conservative handling: if autoescape state cannot be statically determined, emits Needs Review
 *     with lower confidence rather than claiming certainty.
 */

import type {
  Confidence,
  IngestedFile,
  Severity,
  TaintStep,
  VerificationStatus,
} from '../../../shared/types';
import { buildCodeEvidence } from '../evidenceHelper';
import type { RawDetection } from '../layer1ConfigSecrets';
import { getRulePerspectives } from '../threatMappingRegistry';
import {
  extractConstBool,
  extractConstString,
  extractTargetIdentifiers,
  getDottedName,
  getKeywordArg,
  getPySnippet,
  walkPyAst,
  type PyAnnAssign,
  type PyAssign,
  type PyAstNode,
  type PyBinOp,
  type PyCall,
  type PyCompare,
  type PyDict,
  type PyExprStmt,
  type PyFor,
  type PyIf,
  type PyListOrTuple,
  type PyName,
  type PyReturn,
  type PySubscript,
  type PyTry,
  type PyWith,
} from './pythonAstParser';
import {
  resolvePythonCallable,
  type PyFunctionSymbol,
  type PyModuleInfo,
  type PyRouteRecord,
  type PythonFrameworkKind,
  type PythonProjectGraph,
} from './pythonModuleGraph';

// ── Bounds & Constants ───────────────────────────────────────────────────────

const MAX_TEMPLATES_ANALYZED = 400;
const MAX_TEMPLATE_BYTES = 512 * 1024;
const MAX_TEMPLATE_GRAPH_DEPTH = 10;
const MAX_PY_HELPER_DEPTH = 5;
const MAX_TEMPLATE_FLOWS = 300;
const MAX_TAINT_STEPS = 12;

export type TemplateEngineKind = 'Jinja2' | 'Django Templates' | 'Unknown';
export type TemplateAutoescapeState = 'enabled' | 'disabled' | 'bypassed' | 'unresolved';
export type TemplateSinkContext =
  | 'html_text'
  | 'html_attribute'
  | 'url_attribute'
  | 'javascript'
  | 'css'
  | 'raw_html';

// ── Parsed Template IR ───────────────────────────────────────────────────────

export interface ParsedTemplateExpr {
  rawExpr: string;
  baseVar: string;
  fullVarPath: string;
  filters: string[];
  macroCall?: { name: string; args: string[] };
  line: number;
  column: number;
  context: TemplateSinkContext;
  attributeName?: string;
  isUnquotedAttr?: boolean;
  isInsideJsString?: boolean;
  hasSafeUrlPrefix?: boolean;
  autoescapeOverride?: 'on' | 'off';
  snippet: string;
}

export interface ParsedTemplateMacro {
  name: string;
  params: string[];
  line: number;
  endLine: number;
  expressions: ParsedTemplateExpr[];
}

export interface ParsedTemplateFile {
  file: string;
  lines: string[];
  ok: boolean;
  parseErrors: { line: number; message: string }[];
  extendsTarget?: string;
  hasDynamicExtends?: boolean;
  includes: { target?: string; dynamicExpr?: string; line: number }[];
  macroImports: { sourceFile: string; importedNames: Record<string, string>; namespaceAlias?: string; line: number }[];
  macros: Map<string, ParsedTemplateMacro>;
  loopBindings: { itemVar: string; iterVar: string; startLine: number; endLine: number }[];
  expressions: ParsedTemplateExpr[];
  hasTemplateSyntax: boolean;
}

// ── Engine & Autoescape Environment Model ────────────────────────────────────

interface TemplateEnvironmentConfig {
  defaultEngine: TemplateEngineKind;
  djangoAutoescape: TemplateAutoescapeState;
  djangoEvidence: string;
  jinjaEnvAutoescapeByVar: Map<string, { state: TemplateAutoescapeState; evidence: string; file: string; line: number }>;
  flaskAutoescape: TemplateAutoescapeState;
  flaskEvidence: string;
  /** Nothing in the project replaces Flask's own rule, which escapes by file extension. */
  flaskByExtension: boolean;
}

// ── Python Context Taint Model ───────────────────────────────────────────────

type TemplateSanitizer = 'html_escape' | 'int_cast' | 'strict_allowlist' | 'url_allowlist';

interface PyCtxTaint {
  certainty: 'definite' | 'potential';
  sourceLabel: string;
  sourceFile: string;
  sourceLine: number;
  sourceSnippet: string;
  isMarkedSafe: boolean;
  markSafeCall?: { label: string; file: string; line: number; snippet: string };
  sanitizers: Set<TemplateSanitizer>;
  steps: TaintStep[];
}

interface RenderInvocation {
  engineHint: TemplateEngineKind;
  framework: PythonFrameworkKind;
  templateName: string | null;
  templateNameTainted: PyCtxTaint | null;
  envVarName?: string;
  file: string;
  line: number;
  callSnippet: string;
  contextVars: Map<string, PyCtxTaint>;
  contextDictTaint: PyCtxTaint | null;
  functionName: string;
}

export interface PythonTemplateAnalysisResult {
  detections: RawDetection[];
  templatesDiscovered: number;
  templatesParsedSuccessfully: number;
  templatesParsedUnsuccessfully: number;
  templateInheritanceResolved: number;
  unresolvedDynamicTemplates: number;
  findingsSuppressedBySanitizer: number;
  parseFailures: { file: string; line?: number; message: string }[];
  budgetExhaustionReasons: string[];
  timingsMs: {
    discoveryMs: number;
    parsingMs: number;
    inheritanceAndTaintMs: number;
    totalTemplateMs: number;
  };
}

// ── Template File Discovery ──────────────────────────────────────────────────

function isTemplateCandidatePath(filePath: string): boolean {
  const lower = filePath.replace(/\\/g, '/').toLowerCase();
  if (/\.(?:j2|jinja|jinja2)$/.test(lower)) return true;
  if (/\.(?:html|htm)$/.test(lower)) {
    // Skip clearly frontend SPA root index.html only if it has no template syntax (checked later)
    return true;
  }
  return false;
}

function isInTemplatesDir(filePath: string): boolean {
  const parts = filePath.replace(/\\/g, '/').toLowerCase().split('/');
  return parts.some((p) => p === 'templates' || p === 'template');
}

function hasTemplateDelimiters(content: string): boolean {
  return content.includes('{{') || content.includes('{%');
}

/** A template global whose every answer is `url_for('endpoint', …)`: an address of the application, whatever is passed in. */
function buildsOwnUrl(graph: PythonProjectGraph, name: string): boolean {
  const found = [...graph.modules.values()].flatMap((m) => m.allFunctions.filter((f) => f.name === name && f.decorators.some((d) => /\.(?:app_)?template_global$/.test(d.dottedName))));
  if (found.length !== 1) return false;
  let answers = 0;
  let own = true;
  walkPyAst(found[0].node, (n) => {
    if (n._type !== 'Return') return;
    const value = (n as PyReturn).value as PyCall | null;
    answers++;
    if (value?._type !== 'Call' || !/^(?:flask\.|quart\.)?url_for$/.test(getDottedName(value.func) || '') || extractConstString(value.args[0]) === null) own = false;
  });
  return own && answers > 0;
}

/** Fields the project fills with sanitiser output, e.g. `target.body_html = bleach.clean(...)`. */
function sanitisedFields(graph: PythonProjectGraph): Set<string> {
  const fields = new Set<string>();
  const cleaner = /\b(?:bleach|nh3)\.(?:clean|linkify)\b|\bLinker\(|\bCleaner\(|\w*saniti[sz]e\w*\(/;
  // Project functions that return cleaned markup: `format_markdown_as_safe_html(text)`.
  const helpers = new Set<string>();
  for (const mod of graph.modules.values()) {
    for (const fn of mod.allFunctions) if (cleaner.test(mod.parsed.lines.slice(fn.line, fn.endLine).join('\n'))) helpers.add(fn.name);
  }
  for (const mod of graph.modules.values()) {
    for (const line of mod.parsed.lines) {
      const hit = /(?:\.(\w+)|\[\s*['"](\w+)['"]\s*\])\s*=\s*((?:[\w.]+\.)?(\w+)\(.*)/.exec(line);
      if (hit && (helpers.has(hit[4]) || cleaner.test(hit[3]))) fields.add(hit[1] ?? hit[2]);
    }
  }
  return fields;
}

/** `obj.attr|safe`, leaving out framework-generated and already-cleaned values. */
function isUntracedSafeAttribute(expr: ParsedTemplateExpr, cleaned: ReadonlySet<string>, loops: ParsedTemplateFile['loopBindings'], page: string): boolean {
  // Bootstrap-Flask prints the columns named here without escaping.
  if (/\brender_table\(.*\bsafe_columns\s*=\s*[[(]\s*['"]/s.test(expr.rawExpr)) return true;
  // A project's own filter after `safe` returns plain text, which is escaped again; the built-in text filters keep the mark.
  if (expr.filters.includes('safe') && expr.filters.slice(expr.filters.indexOf('safe') + 1).some((f) => !/^(?:safe|upper|lower|trim|title|capitalize|capfirst|truncate\w*|linebreaks\w*|default|indent|replace|wordwrap)$/.test(f))) return false;
  // `data: {{ points|safe }}` holds serialised data, and a form's own target is chosen by the server.
  if ((expr.context === 'javascript' && !expr.isInsideJsString) || expr.attributeName === 'action') return false;
  // `{% for id, text in rows %}{{ text|safe }}`, `{{ row[2]|safe }}` and `{{ decode(text)|safe }}` print a stored column.
  const looped = (name: string) => loops.some((l) => l.itemVar === name && expr.line >= l.startLine && expr.line <= l.endLine);
  const column = expr.macroCall ? /(?:^|\.)b(?:ase)?64\w*$|decode$/.test(expr.macroCall.name) && expr.macroCall.args.some((a) => looped(a.split(/[.[]/)[0])) ? expr.macroCall.args[0] : ''
    : looped(expr.baseVar) && /^\w+(?:\[[^\]]+\])?$/.test(expr.fullVarPath) ? expr.fullVarPath : '';
  // `{% for id, name, message in rows %}` unpacks a row; `{% for category, message in messages %}` shows what the server flashed.
  const own = loops.find((l) => l.itemVar === column && expr.line >= l.startLine && expr.line <= l.endLine);
  const unpacked = !!own && !/messages|flash|choices/i.test(own.iterVar) && !new RegExp(`\\b${own.iterVar.replace(/\W/g, '\\$&')}\\s*=\\s*get_flashed_messages`).test(page) && loops.some((l) => l !== own && l.startLine === own.startLine && l.iterVar === own.iterVar && l.itemVar !== column);
  if (column && expr.filters.join() === 'safe') return !!expr.macroCall || !(unpacked ? /(?:html|id|url|markup|icon|svg)$/i : /(?:html|id|url|markup|icon|svg)$|^(?:form|field|error|message|item|tag|option|link|menu|widget)s?$/i).test(column.replace(/['"\]]+$/, ''));
  if (expr.macroCall || !(expr.filters.includes('safe') || expr.autoescapeOverride === 'off')) return false;
  if (expr.filters.some((f) => /escape|clean|sanitiz|bleach|striptags|json|int$|float|length|date/.test(f))) return false;
  const parts = expr.fullVarPath.split('.');
  if (cleaned.has(parts[parts.length - 1])) return false;
  // `get_full_path` is percent-encoded and `*_id` values are keys, so neither carries markup.
  if (parts[0] === 'request' && /^get_full_path$|_id$/.test(parts[parts.length - 1])) return false;
  if (parts.length < 2 || !/^[A-Za-z_]\w*$/.test(parts[0])) return false;
  if (/^(?:form|formset|csrf_token|static|settings|config|block|forloop|loop|messages)$/.test(parts[0])) return false;
  return !/^(?:id|pk|help_text|label|label_tag|as_p|as_table|as_ul)$/.test(parts[parts.length - 1]) && !parts.slice(1).includes('label');
}

// ── Template Parser (Bounded & Malformed-Resilient) ──────────────────────────

function computeLineAndCol(content: string, offset: number): { line: number; column: number } {
  let line = 1;
  let lastNewline = -1;
  for (let i = 0; i < offset && i < content.length; i++) {
    if (content.charCodeAt(i) === 10) {
      line++;
      lastNewline = i;
    }
  }
  return { line, column: offset - lastNewline };
}

function extractExprBaseAndFilters(raw: string): {
  baseVar: string;
  fullVarPath: string;
  filters: string[];
  macroCall?: { name: string; args: string[] };
} {
  // Split on top-level `|` (outside quotes and parens)
  const parts: string[] = [];
  let cur = '';
  let depth = 0;
  let quote: string | null = null;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (quote) {
      cur += ch;
      if (ch === quote && raw[i - 1] !== '\\') quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
    if (ch === '|' && depth === 0) {
      parts.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) parts.push(cur.trim());

  const head = (parts[0] || '').trim();
  const filters = parts
    .slice(1)
    .map((f) => f.split('(')[0].split(':')[0].trim().toLowerCase())
    .filter(Boolean);

  // Detect macro call: `render_badge(user_bio)` or `macros.render_badge(user_bio, title)`
  const callMatch = head.match(/^([A-Za-z_][A-Za-z0-9_.]*)\s*\(([^)]*)\)$/);
  if (callMatch) {
    const fnName = callMatch[1];
    const argList = callMatch[2]
      .split(',')
      .map((a) => a.trim())
      .filter(Boolean)
      .map((a) => {
        const eqIdx = a.indexOf('=');
        return eqIdx > 0 ? a.slice(eqIdx + 1).trim() : a;
      });
    const firstVarMatch = argList[0]?.match(/^([A-Za-z_][A-Za-z0-9_]*)/);
    return {
      baseVar: firstVarMatch ? firstVarMatch[1] : fnName.split('.')[0],
      fullVarPath: head,
      filters,
      macroCall: { name: fnName, args: argList },
    };
  }

  // Extract root identifier from `user.bio`, `data['bio']`, `items[0].name`, etc.
  const idMatch = head.match(/^([A-Za-z_][A-Za-z0-9_]*)/);
  const baseVar = idMatch ? idMatch[1] : '';
  return { baseVar, fullVarPath: head, filters };
}

/**
 * Quote-state-aware forward scanner for an HTML opening tag fragment (`<button onclick="trackItem('`).
 * Correctly tracks nested quotes (e.g. single-quoted JS strings inside double-quoted HTML attributes
 * and vice-versa) so inline event handlers and style/URL attributes are never misclassified as HTML text.
 */
function parseOpenTagAttributeContext(tagFragment: string): {
  attributeName: string;
  valuePrefix: string;
  isUnquotedAttr: boolean;
  outerQuote: '"' | "'" | null;
} | null {
  // Must start with `<tagName` followed by whitespace (not `<!--`, `</`, `<!`, `<?`)
  const openMatch = tagFragment.match(/^<([a-zA-Z][a-zA-Z0-9_.:-]*)(?=\s)/);
  if (!openMatch) return null;

  let i = openMatch[0].length;
  const len = tagFragment.length;

  while (i < len) {
    // Skip whitespace
    while (i < len && /\s/.test(tagFragment[i])) i++;
    if (i >= len) return null;

    // Read attribute name
    const nameStart = i;
    while (i < len && /[a-zA-Z0-9_.:-]/.test(tagFragment[i])) i++;
    const attrName = tagFragment.slice(nameStart, i);
    if (!attrName) {
      i++;
      continue;
    }

    // Skip whitespace before `=`
    while (i < len && /\s/.test(tagFragment[i])) i++;
    if (i >= len || tagFragment[i] !== '=') {
      // Boolean attribute (no `=`)
      continue;
    }
    i++; // consume `=`

    // Skip whitespace after `=`
    while (i < len && /\s/.test(tagFragment[i])) i++;
    if (i >= len) {
      // Expression starts immediately after `attr=` (unquoted)
      return {
        attributeName: attrName.toLowerCase(),
        valuePrefix: '',
        isUnquotedAttr: true,
        outerQuote: null,
      };
    }

    const ch = tagFragment[i];
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i++; // consume opening HTML attribute quote
      const valStart = i;
      // Scan until matching outer quote (inner opposite quotes like `'` inside `"..."` do NOT close the attribute!)
      while (i < len && tagFragment[i] !== quote) {
        i++;
      }
      if (i >= len) {
        // Still inside this quoted attribute right at `{{`!
        return {
          attributeName: attrName.toLowerCase(),
          valuePrefix: tagFragment.slice(valStart),
          isUnquotedAttr: false,
          outerQuote: quote,
        };
      }
      i++; // consume closing quote and move to next attribute
    } else {
      // Unquoted attribute value
      const valStart = i;
      while (i < len && !/[\s"'=<>`]/.test(tagFragment[i])) i++;
      if (i >= len) {
        return {
          attributeName: attrName.toLowerCase(),
          valuePrefix: tagFragment.slice(valStart),
          isUnquotedAttr: true,
          outerQuote: null,
        };
      }
    }
  }

  return null;
}

/**
 * Checks whether the end of a JavaScript snippet is currently inside a single- or double-quoted JS string literal.
 */
function isEndInsideJsStringLiteral(jsPrefix: string): boolean {
  let quote: string | null = null;
  for (let i = 0; i < jsPrefix.length; i++) {
    const ch = jsPrefix[i];
    if (quote) {
      if (ch === '\\') {
        i++; // skip escaped character
        continue;
      }
      if (ch === quote) quote = null;
    } else if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch;
    }
  }
  return quote === "'" || quote === '"';
}

/**
 * Determine the HTML / DOM / JS / CSS context immediately surrounding offset `exprStart`
 * in template text.
 */
function classifyTemplateContextAtOffset(
  content: string,
  exprStart: number,
  autoescapeOverride: 'on' | 'off' | undefined,
  filePath?: string,
): {
  context: TemplateSinkContext;
  attributeName?: string;
  isUnquotedAttr?: boolean;
  isInsideJsString?: boolean;
  hasSafeUrlPrefix?: boolean;
} {
  // Template-generated JavaScript files (e.g., `widget.js.j2`, `config.js.jinja`)
  if (filePath && /\.js\.(?:j2|jinja|jinja2)$/i.test(filePath)) {
    const jsPrefix = content.slice(Math.max(0, exprStart - 500), exprStart);
    return {
      context: 'javascript',
      isInsideJsString: isEndInsideJsStringLiteral(jsPrefix),
    };
  }

  // Look back up to 4000 chars for enclosing <script> or <style> tags
  const lookbackStart = Math.max(0, exprStart - 4000);
  const prefix = content.slice(lookbackStart, exprStart);
  const lowerPrefix = prefix.toLowerCase();

  // Check if inside <script ...> (not closed by </script>)
  const lastScriptOpen = lowerPrefix.lastIndexOf('<script');
  const lastScriptClose = lowerPrefix.lastIndexOf('</script');
  if (lastScriptOpen !== -1 && lastScriptOpen > lastScriptClose) {
    const scriptTagEnd = lowerPrefix.indexOf('>', lastScriptOpen);
    if (scriptTagEnd !== -1 && scriptTagEnd < lowerPrefix.length) {
      const openTagHeader = lowerPrefix.slice(lastScriptOpen, scriptTagEnd);
      // `<script type="application/json">` or `ld+json` is a non-executable data block
      if (!/type\s*=\s*["']application\/(?:ld\+)?json["']/i.test(openTagHeader)) {
        const jsBodyPrefix = prefix.slice(scriptTagEnd + 1);
        return {
          context: 'javascript',
          isInsideJsString: isEndInsideJsStringLiteral(jsBodyPrefix),
        };
      }
    }
  }

  // Check if inside <style ...> (not closed by </style>)
  const lastStyleOpen = lowerPrefix.lastIndexOf('<style');
  const lastStyleClose = lowerPrefix.lastIndexOf('</style');
  if (lastStyleOpen !== -1 && lastStyleOpen > lastStyleClose) {
    const styleTagEnd = lowerPrefix.indexOf('>', lastStyleOpen);
    if (styleTagEnd !== -1 && styleTagEnd < lowerPrefix.length) {
      return { context: 'css' };
    }
  }

  // Check if inside an HTML opening tag `<tag ... {{ expr }} ...>`
  const lastLt = prefix.lastIndexOf('<');
  const lastGt = prefix.lastIndexOf('>');
  if (lastLt !== -1 && lastLt > lastGt) {
    const tagFragment = prefix.slice(lastLt);
    // Skip HTML comments <!-- ... -->
    if (!tagFragment.startsWith('<!--')) {
      const attrCtx = parseOpenTagAttributeContext(tagFragment);
      if (attrCtx) {
        const { attributeName: attrName, valuePrefix, isUnquotedAttr } = attrCtx;

        if (/^on[a-z][a-z0-9_-]*$/i.test(attrName)) {
          return {
            context: 'javascript',
            attributeName: attrName,
            isUnquotedAttr,
            isInsideJsString: isEndInsideJsStringLiteral(valuePrefix),
          };
        }
        if (attrName === 'style') {
          return { context: 'css', attributeName: attrName, isUnquotedAttr };
        }
        if (
          attrName === 'href' ||
          attrName === 'src' ||
          attrName === 'action' ||
          attrName === 'formaction' ||
          attrName === 'poster' ||
          attrName === 'data' ||
          attrName === 'xlink:href'
        ) {
          const trimmedVal = valuePrefix.trim();
          // After `?` or `#`, or behind a `{% url %}` / `url_for()` prefix, the value cannot choose the scheme.
          const fixedPrefix = !isUnquotedAttr && /^\{(?:%\s*(?:url|static)\b|\{\s*url_for\b)|[?#]/.test(trimmedVal);
          const hasSafeUrlPrefix = fixedPrefix || (isUnquotedAttr
            ? /^(?:https?:\/\/|\/[^/]|#|\?)/i.test(trimmedVal)
            : /^(?:https?:\/\/|\/[^/]|#|\?|mailto:|tel:)/i.test(trimmedVal) ||
              trimmedVal.includes('/'));
          return {
            context: 'url_attribute',
            attributeName: attrName,
            isUnquotedAttr,
            hasSafeUrlPrefix,
          };
        }
        return { context: 'html_attribute', attributeName: attrName, isUnquotedAttr };
      }
    }
  }

  if (autoescapeOverride === 'off') {
    return { context: 'raw_html' };
  }
  return { context: 'html_text' };
}

export function parseTemplateFile(file: IngestedFile): ParsedTemplateFile {
  const lines = file.content.split(/\r?\n/);
  const parseErrors: { line: number; message: string }[] = [];
  const includes: ParsedTemplateFile['includes'] = [];
  const macroImports: ParsedTemplateFile['macroImports'] = [];
  const macros = new Map<string, ParsedTemplateMacro>();
  const loopBindings: ParsedTemplateFile['loopBindings'] = [];
  const expressions: ParsedTemplateExpr[] = [];

  let extendsTarget: string | undefined;
  let hasDynamicExtends = false;

  if (file.content.length > MAX_TEMPLATE_BYTES) {
    return {
      file: file.path,
      lines,
      ok: false,
      parseErrors: [{ line: 1, message: `Template exceeds ${MAX_TEMPLATE_BYTES} byte parse limit.` }],
      includes,
      macroImports,
      macros,
      loopBindings,
      expressions,
      hasTemplateSyntax: hasTemplateDelimiters(file.content),
    };
  }

  const content = file.content;
  let hasTemplateSyntax = false;
  const autoescapeStack: ('on' | 'off')[] = [];
  const loopStack: { itemVar: string; iterVar: string; startLine: number }[] = [];
  let activeMacro: ParsedTemplateMacro | null = null;
  let inRawBlock = false;
  let inVerbatimBlock = false;

  let i = 0;
  while (i < content.length) {
    // Skip Jinja2 / Django comments `{# ... #}`
    if (content[i] === '{' && content[i + 1] === '#') {
      hasTemplateSyntax = true;
      const closeIdx = content.indexOf('#}', i + 2);
      if (closeIdx === -1) {
        const pos = computeLineAndCol(content, i);
        parseErrors.push({ line: pos.line, message: 'Unclosed template comment `{#`.' });
        break;
      }
      i = closeIdx + 2;
      continue;
    }

    // Block tag `{% ... %}`
    if (content[i] === '{' && content[i + 1] === '%') {
      hasTemplateSyntax = true;
      const closeIdx = content.indexOf('%}', i + 2);
      if (closeIdx === -1) {
        const pos = computeLineAndCol(content, i);
        parseErrors.push({ line: pos.line, message: 'Unclosed template tag `{%`.' });
        break;
      }
      const pos = computeLineAndCol(content, i);
      const inner = content
        .slice(i + 2, closeIdx)
        .replace(/^-|-$/g, '')
        .trim();

      if (/^raw\b/.test(inner)) {
        inRawBlock = true;
      } else if (/^endraw\b/.test(inner)) {
        inRawBlock = false;
      } else if (/^verbatim\b/.test(inner)) {
        inVerbatimBlock = true;
      } else if (/^endverbatim\b/.test(inner)) {
        inVerbatimBlock = false;
      } else if (!inRawBlock && !inVerbatimBlock) {
        // `{% extends "base.html" %}`
        const extMatch = inner.match(/^extends\s+(.+)$/);
        if (extMatch) {
          const lit = extMatch[1].trim().match(/^["']([^"']+)["']$/);
          if (lit) extendsTarget = lit[1];
          else hasDynamicExtends = true;
        }

        // `{% include "partial.html" ... %}`
        const incMatch = inner.match(/^include\s+(.+)$/);
        if (incMatch) {
          const lit = incMatch[1].trim().match(/^["']([^"']+)["']/);
          if (lit) {
            includes.push({ target: lit[1], line: pos.line });
          } else {
            includes.push({ dynamicExpr: incMatch[1].trim(), line: pos.line });
          }
        }

        // `{% from "macros.html" import a, b as c %}`
        const fromImp = inner.match(/^from\s+["']([^"']+)["']\s+import\s+(.+)$/);
        if (fromImp) {
          const sourceFile = fromImp[1];
          const importedNames: Record<string, string> = {};
          for (const part of fromImp[2].split(',')) {
            const m = part.trim().match(/^([A-Za-z_][A-Za-z0-9_]*)(?:\s+as\s+([A-Za-z_][A-Za-z0-9_]*))?/);
            if (m) {
              importedNames[m[2] || m[1]] = m[1];
            }
          }
          macroImports.push({ sourceFile, importedNames, line: pos.line });
        }

        // `{% import "macros.html" as m %}`
        const nsImp = inner.match(/^import\s+["']([^"']+)["']\s+as\s+([A-Za-z_][A-Za-z0-9_]*)/);
        if (nsImp) {
          macroImports.push({
            sourceFile: nsImp[1],
            importedNames: {},
            namespaceAlias: nsImp[2],
            line: pos.line,
          });
        }

        // `{% macro name(arg1, arg2=default) %}`
        const macroMatch = inner.match(/^macro\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)/);
        if (macroMatch) {
          const params = macroMatch[2]
            .split(',')
            .map((p) => p.split('=')[0].trim())
            .filter(Boolean);
          activeMacro = {
            name: macroMatch[1],
            params,
            line: pos.line,
            endLine: pos.line,
            expressions: [],
          };
        } else if (/^endmacro\b/.test(inner)) {
          if (activeMacro) {
            activeMacro.endLine = pos.line;
            macros.set(activeMacro.name, activeMacro);
            activeMacro = null;
          }
        }

        // `{% autoescape off/false/on/true %}` / `{% endautoescape %}`
        const aeMatch = inner.match(/^autoescape\s+(off|false|on|true)\b/i);
        if (aeMatch) {
          const val = aeMatch[1].toLowerCase();
          autoescapeStack.push(val === 'off' || val === 'false' ? 'off' : 'on');
        } else if (/^endautoescape\b/i.test(inner)) {
          if (autoescapeStack.length > 0) autoescapeStack.pop();
        }

        // `{% for item in items %}` / `{% endfor %}`
        const forMatch = inner.match(/^for\s+([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s+in\s+([A-Za-z_][A-Za-z0-9_.]*)/);
        if (forMatch) {
          loopStack.push({
            itemVar: forMatch[1],
            iterVar: forMatch[2].split('.')[0],
            startLine: pos.line,
          });
        } else if (/^endfor\b/.test(inner)) {
          const popped = loopStack.pop();
          // `{% for k, v in d.items %}` binds every name.
          for (const itemVar of popped ? popped.itemVar.split(/\s*,\s*/) : []) {
            loopBindings.push({ itemVar, iterVar: popped!.iterVar, startLine: popped!.startLine, endLine: pos.line });
          }
        }
      }

      i = closeIdx + 2;
      continue;
    }

    // Variable interpolation `{{ ... }}`
    if (!inRawBlock && !inVerbatimBlock && content[i] === '{' && content[i + 1] === '{') {
      hasTemplateSyntax = true;
      const closeIdx = content.indexOf('}}', i + 2);
      if (closeIdx === -1) {
        const pos = computeLineAndCol(content, i);
        parseErrors.push({ line: pos.line, message: 'Unclosed template expression `{{`.' });
        break;
      }
      const pos = computeLineAndCol(content, i);
      const rawExpr = content
        .slice(i + 2, closeIdx)
        .replace(/^-|-$/g, '')
        .trim();

      if (rawExpr.length > 0) {
        const { baseVar, fullVarPath, filters, macroCall } = extractExprBaseAndFilters(rawExpr);
        const autoescapeOverride =
          autoescapeStack.length > 0 ? autoescapeStack[autoescapeStack.length - 1] : undefined;
        const ctxInfo = classifyTemplateContextAtOffset(content, i, autoescapeOverride, file.path);

        const exprObj: ParsedTemplateExpr = {
          rawExpr,
          baseVar,
          fullVarPath,
          filters,
          macroCall,
          line: pos.line,
          column: pos.column,
          context: ctxInfo.context,
          attributeName: ctxInfo.attributeName,
          isUnquotedAttr: ctxInfo.isUnquotedAttr,
          isInsideJsString: ctxInfo.isInsideJsString,
          hasSafeUrlPrefix: ctxInfo.hasSafeUrlPrefix,
          autoescapeOverride,
          snippet: (lines[pos.line - 1] || '').trim(),
        };

        if (activeMacro) {
          activeMacro.expressions.push(exprObj);
        } else {
          expressions.push(exprObj);
        }
      }

      i = closeIdx + 2;
      continue;
    }

    i++;
  }

  if (autoescapeStack.length > 0) {
    parseErrors.push({ line: lines.length, message: 'Unclosed `{% autoescape %}` block.' });
  }
  if (activeMacro) {
    parseErrors.push({ line: activeMacro.line, message: `Unclosed \`{% macro ${activeMacro.name} %}\` block.` });
    macros.set(activeMacro.name, activeMacro);
  }

  return {
    file: file.path,
    lines,
    ok: parseErrors.length === 0,
    parseErrors,
    extendsTarget,
    hasDynamicExtends,
    includes,
    macroImports,
    macros,
    loopBindings,
    expressions,
    hasTemplateSyntax,
  };
}

// ── Engine & Autoescape Policy Inference from Python AST ─────────────────────

function inferTemplateEnvironmentConfig(graph: PythonProjectGraph): TemplateEnvironmentConfig {
  const hasDjango = graph.detectedFrameworks.some((f) => f.name.includes('Django'));
  const hasFlask = graph.detectedFrameworks.some((f) => f.name === 'Flask');
  let hasJinjaImport = false;

  const jinjaEnvAutoescapeByVar = new Map<
    string,
    { state: TemplateAutoescapeState; evidence: string; file: string; line: number }
  >();
  let djangoAutoescape: TemplateAutoescapeState = 'enabled';
  let djangoEvidence = 'DjangoTemplates default autoescaping (autoescape=True unless overridden in TEMPLATES OPTIONS).';
  let flaskAutoescape: TemplateAutoescapeState = 'enabled';
  let flaskEvidence = 'Flask Jinja2 default select_autoescape enabled for HTML/XML templates.';
  let flaskByExtension = true;

  for (const mod of graph.modules.values()) {
    if (!mod.parsed.ok || !mod.parsed.ast) continue;
    for (const imp of mod.imports.values()) {
      if (imp.rawModule.startsWith('jinja2')) hasJinjaImport = true;
    }

    // 1. Inspect Django `TEMPLATES = [...]` in settings modules
    const templatesSetting = mod.topLevelAssigns.get('TEMPLATES');
    if (templatesSetting && templatesSetting.value._type === 'List') {
      for (const el of (templatesSetting.value as PyListOrTuple).elts || []) {
        if (el._type !== 'Dict') continue;
        const d = el as PyDict;
        let backendStr = '';
        let optionsNode: PyAstNode | undefined;
        for (let idx = 0; idx < (d.keys || []).length; idx++) {
          const k = extractConstString(d.keys[idx]);
          if (k === 'BACKEND') backendStr = extractConstString(d.values[idx]) || '';
          if (k === 'OPTIONS') optionsNode = d.values[idx];
        }
        if (optionsNode && optionsNode._type === 'Dict') {
          const od = optionsNode as PyDict;
          for (let idx = 0; idx < (od.keys || []).length; idx++) {
            const ok = extractConstString(od.keys[idx]);
            if (ok === 'autoescape') {
              const valNode = od.values[idx];
              const b = extractConstBool(valNode);
              if (b === false) {
                djangoAutoescape = 'disabled';
                djangoEvidence = `Django TEMPLATES OPTIONS explicitly sets 'autoescape': False in ${mod.file}:${valNode.lineno || templatesSetting.line}.`;
              } else if (b === true) {
                djangoAutoescape = 'enabled';
                djangoEvidence = `Django TEMPLATES OPTIONS sets 'autoescape': True in ${mod.file}:${valNode.lineno || templatesSetting.line}.`;
              } else {
                djangoAutoescape = 'unresolved';
                djangoEvidence = `Django TEMPLATES OPTIONS 'autoescape' is dynamically configured in ${mod.file}:${valNode.lineno || templatesSetting.line} and cannot be statically verified.`;
              }
            }
          }
        }
        void backendStr;
      }
    }

    // 2. Inspect `env = jinja2.Environment(...)` and `app.jinja_env.autoescape = ...`
    walkPyAst(mod.parsed.ast, (node) => {
      if ((node._type === 'Attribute' && /^(?:autoescape|jinja_options|select_jinja_autoescape)$/.test(String((node as { attr?: string }).attr))) ||
        (/FunctionDef$/.test(node._type) && (node as { name?: string }).name === 'select_jinja_autoescape')) flaskByExtension = false;
      if (node._type === 'Assign') {
        const a = node as PyAssign;
        if ((a.targets || []).some((t) => /(?:^|\.)jinja_options$/.test(getDottedName(t) || ''))) flaskByExtension = false;
        // `app.jinja_env.autoescape = False` or dynamic
        for (const t of a.targets || []) {
          const td = getDottedName(t) || '';
          if (td.endsWith('.jinja_env.autoescape') || td.endsWith('.autoescape')) {
            const b = extractConstBool(a.value);
            if (b === false) {
              flaskAutoescape = 'disabled';
              flaskEvidence = `Flask Jinja2 autoescape explicitly disabled via \`${td} = False\` at ${mod.file}:${a.lineno || 1}.`;
              const baseVar = td.split('.')[0];
              jinjaEnvAutoescapeByVar.set(baseVar, {
                state: 'disabled',
                evidence: flaskEvidence,
                file: mod.file,
                line: a.lineno || 1,
              });
            } else if (b === null) {
              flaskAutoescape = 'unresolved';
              flaskEvidence = `Flask Jinja2 autoescape assigned dynamically via \`${td}\` at ${mod.file}:${a.lineno || 1}.`;
            }
          }
        }

        // `env = Environment(...)`
        if (a.value._type === 'Call') {
          const call = a.value as PyCall;
          const dotted = getDottedName(call.func) || '';
          const short = dotted.split('.').pop() || '';
          if (short === 'Environment' && (hasJinjaImport || dotted.includes('jinja2'))) {
            const aeNode = getKeywordArg(call, 'autoescape');
            let state: TemplateAutoescapeState;
            let evidence: string;
            const line = call.lineno || a.lineno || 1;
            if (!aeNode) {
              // Jinja2 `Environment()` defaults to autoescape=False!
              state = 'disabled';
              evidence = `Standalone jinja2.Environment() at ${mod.file}:${line} omits \`autoescape\`, which defaults to False in Jinja2.`;
            } else {
              const b = extractConstBool(aeNode);
              const aeCallDotted = aeNode._type === 'Call' ? getDottedName((aeNode as PyCall).func) || '' : '';
              if (b === false) {
                state = 'disabled';
                evidence = `jinja2.Environment(autoescape=False) explicitly disables autoescaping at ${mod.file}:${line}.`;
              } else if (b === true || aeCallDotted.endsWith('select_autoescape')) {
                state = 'enabled';
                evidence = `jinja2.Environment enables autoescaping at ${mod.file}:${line}.`;
              } else {
                state = 'unresolved';
                evidence = `jinja2.Environment(autoescape=...) uses a non-literal expression at ${mod.file}:${line}; autoescape state cannot be statically determined.`;
              }
            }
            for (const target of a.targets || []) {
              for (const name of extractTargetIdentifiers(target)) {
                jinjaEnvAutoescapeByVar.set(name, { state, evidence, file: mod.file, line });
              }
            }
          }
        }
      }
    });
  }

  let defaultEngine: TemplateEngineKind = 'Unknown';
  if (hasDjango && !hasFlask) defaultEngine = 'Django Templates';
  else if (hasFlask || hasJinjaImport) defaultEngine = 'Jinja2';
  else if (hasDjango) defaultEngine = 'Django Templates';

  return {
    defaultEngine,
    djangoAutoescape,
    djangoEvidence,
    jinjaEnvAutoescapeByVar,
    flaskAutoescape,
    flaskEvidence,
    flaskByExtension,
  };
}

// ── Lightweight Python View -> Helper -> Render Call Context Extractor ───────

function cloneCtxTaint(t: PyCtxTaint, step?: TaintStep): PyCtxTaint {
  const steps = step && t.steps.length < MAX_TAINT_STEPS ? [...t.steps, step] : [...t.steps];
  return {
    certainty: t.certainty,
    sourceLabel: t.sourceLabel,
    sourceFile: t.sourceFile,
    sourceLine: t.sourceLine,
    sourceSnippet: t.sourceSnippet,
    isMarkedSafe: t.isMarkedSafe,
    markSafeCall: t.markSafeCall,
    sanitizers: new Set(t.sanitizers),
    steps,
  };
}

function mergeCtxTaint(a: PyCtxTaint | null, b: PyCtxTaint | null): PyCtxTaint | null {
  if (!a) return b;
  if (!b) return a;
  const primary = a.certainty === 'definite' ? a : b;
  const out = cloneCtxTaint(primary);
  const inter = new Set<TemplateSanitizer>();
  for (const s of a.sanitizers) if (b.sanitizers.has(s)) inter.add(s);
  out.sanitizers = inter;
  if (a.isMarkedSafe || b.isMarkedSafe) {
    out.isMarkedSafe = true;
    out.markSafeCall = a.markSafeCall || b.markSafeCall;
  }
  return out;
}

class PythonRenderContextExtractor {
  private readonly graph: PythonProjectGraph;
  private readonly envConfig: TemplateEnvironmentConfig;
  readonly invocations: RenderInvocation[] = [];
  private helperReturnDicts = new Map<string, Map<string, PyCtxTaint>>();

  constructor(graph: PythonProjectGraph, envConfig: TemplateEnvironmentConfig) {
    this.graph = graph;
    this.envConfig = envConfig;
  }

  extract(): RenderInvocation[] {
    const visitedEntries = new Set<string>();

    for (const route of this.graph.routes) {
      if (!route.handlerFunction) continue;
      visitedEntries.add(route.handlerFunction.id);
      const env = this.seedRouteEnv(route);
      this.walkFunction(route.handlerFunction, env, new Map(), {
        framework: route.framework,
        depth: 0,
        callStack: new Set([route.handlerFunction.id]),
        constStrings: new Map(),
      });
    }

    for (const mod of this.graph.modules.values()) {
      if (!mod.parsed.ok || !mod.parsed.ast) continue;
      const fw = this.inferModFw(mod);
      for (const fn of mod.allFunctions) {
        if (visitedEntries.has(fn.id)) continue;
        if (this.fnTouchesRequestOrRender(fn)) {
          this.walkFunction(fn, new Map(), new Map(), {
            framework: fw,
            depth: 0,
            callStack: new Set([fn.id]),
            constStrings: new Map(),
          });
        }
      }
    }

    return this.invocations;
  }

  private inferModFw(mod: PyModuleInfo): PythonFrameworkKind {
    for (const imp of mod.imports.values()) {
      if (imp.rawModule.startsWith('flask')) return 'Flask';
      if (imp.rawModule.startsWith('django')) return 'Django';
      if (imp.rawModule.startsWith('fastapi') || imp.rawModule.startsWith('starlette')) return 'FastAPI';
    }
    return 'General Python';
  }

  private fnTouchesRequestOrRender(fn: PyFunctionSymbol): boolean {
    let hit = false;
    walkPyAst(fn.node, (n) => {
      if (hit) return false;
      if (n._type === 'Attribute') {
        const d = getDottedName(n) || '';
        if (/^request\.(?:args|form|values|json|get_json|data|GET|POST|body|META|COOKIES|query_params)/.test(d)) {
          hit = true;
          return false;
        }
      }
    });
    return hit;
  }

  private seedRouteEnv(route: PyRouteRecord): Map<string, PyCtxTaint> {
    const env = new Map<string, PyCtxTaint>();
    const fn = route.handlerFunction!;
    const mod = this.graph.modules.get(fn.file);
    const lines = mod?.parsed.lines || [];
    const pathParamSet = new Set(route.pathParams);

    for (const param of fn.params) {
      if (param === 'self' || param === 'cls' || param === 'request' || param === 'req') continue;
      const ann = (fn.paramAnnotations[param] || '').toLowerCase();
      if (ann.includes('request') || ann.includes('response') || ann.includes('session')) continue;
      const isInt = ann === 'int' || ann === 'float' || ann === 'bool' || ann === 'uuid' ||
        route.path.includes(`<int:${param}>`) || route.path.includes(`<uuid:${param}>`);
      if (route.framework === 'FastAPI' || pathParamSet.has(param)) {
        const snippet = getPySnippet(lines, fn.line);
        const t: PyCtxTaint = {
          certainty: 'definite',
          sourceLabel: `${route.framework} parameter \`${param}\` (${route.path})`,
          sourceFile: fn.file,
          sourceLine: fn.line,
          sourceSnippet: snippet,
          isMarkedSafe: false,
          sanitizers: isInt ? new Set(['int_cast']) : new Set(),
          steps: [{ role: 'source', label: `${route.framework} parameter \`${param}\``, file: fn.file, line: fn.line, snippet }],
        };
        env.set(param, t);
      }
    }
    return env;
  }

  private walkFunction(
    fn: PyFunctionSymbol,
    env: Map<string, PyCtxTaint>,
    dictVars: Map<string, Map<string, PyCtxTaint>>,
    ctx: {
      framework: PythonFrameworkKind;
      depth: number;
      callStack: Set<string>;
      constStrings: Map<string, string>;
    },
  ): { value: PyCtxTaint | null; dictFields?: Map<string, PyCtxTaint> } {
    const mod = this.graph.modules.get(fn.file);
    if (!mod) return { value: null };

    const constStrings = new Map(ctx.constStrings);
    for (const [k, a] of mod.topLevelAssigns.entries()) {
      const lit = extractConstString(a.value);
      if (lit !== null && !env.has(k)) constStrings.set(k, lit);
    }

    const ret = { value: null as PyCtxTaint | null, dictFields: undefined as Map<string, PyCtxTaint> | undefined };
    this.walkStmts(fn.node.body || [], mod, fn, env, dictVars, { ...ctx, constStrings }, ret);
    return ret;
  }

  private walkStmts(
    stmts: PyAstNode[],
    mod: PyModuleInfo,
    fn: PyFunctionSymbol,
    env: Map<string, PyCtxTaint>,
    dictVars: Map<string, Map<string, PyCtxTaint>>,
    ctx: {
      framework: PythonFrameworkKind;
      depth: number;
      callStack: Set<string>;
      constStrings: Map<string, string>;
    },
    ret: { value: PyCtxTaint | null; dictFields?: Map<string, PyCtxTaint> },
  ): void {
    for (const stmt of stmts) {
      const line = stmt.lineno || fn.line;
      switch (stmt._type) {
        case 'Assign': {
          const a = stmt as PyAssign;
          const res = this.evalExpr(a.value, mod, fn, env, dictVars, ctx);
          const lit = !res.taint ? extractConstString(a.value) : null;
          let trackedTemplateRef: string | null = null;
          if (a.value._type === 'Call') {
            const valCall = a.value as PyCall;
            const valDotted = getDottedName(valCall.func) || '';
            const valShort = valDotted.split('.').pop() || '';
            if (valShort === 'get_template') {
              const arg0 = valCall.args[0];
              const tName = arg0
                ? extractConstString(arg0) || ctx.constStrings.get(getDottedName(arg0) || '') || ''
                : '';
              const envName =
                valCall.func._type === 'Attribute'
                  ? getDottedName((valCall.func as { value: PyAstNode }).value) || ''
                  : '';
              trackedTemplateRef = `${envName}::${tName}`;
            }
          }
          for (const target of a.targets || []) {
            // `ctx["bio"] = bio`
            if (target._type === 'Subscript') {
              const sub = target as PySubscript;
              const base = getDottedName(sub.value);
              const key = extractConstString(sub.slice);
              if (base && key && res.taint) {
                const map = dictVars.get(base) || new Map<string, PyCtxTaint>();
                map.set(key, res.taint);
                dictVars.set(base, map);
              }
              continue;
            }
            for (const name of extractTargetIdentifiers(target)) {
              if (trackedTemplateRef !== null) {
                ctx.constStrings.set(`__tmpl__${name}`, trackedTemplateRef);
              }
              if (res.taint) {
                env.set(
                  name,
                  cloneCtxTaint(res.taint, {
                    role: 'propagator',
                    label: `Assigned to \`${name}\``,
                    file: mod.file,
                    line,
                    snippet: getPySnippet(mod.parsed.lines, line),
                  }),
                );
                ctx.constStrings.delete(name);
              } else {
                env.delete(name);
                if (lit !== null) ctx.constStrings.set(name, lit);
                else ctx.constStrings.delete(name);
              }
              if (res.dictFields) {
                dictVars.set(name, new Map(res.dictFields));
              } else {
                dictVars.delete(name);
              }
            }
          }
          break;
        }
        case 'AnnAssign': {
          const aa = stmt as PyAnnAssign;
          if (aa.value) {
            const res = this.evalExpr(aa.value, mod, fn, env, dictVars, ctx);
            for (const name of extractTargetIdentifiers(aa.target)) {
              if (res.taint) env.set(name, res.taint);
              else env.delete(name);
              if (res.dictFields) dictVars.set(name, new Map(res.dictFields));
            }
          }
          break;
        }
        case 'Expr': {
          this.evalExpr((stmt as PyExprStmt).value, mod, fn, env, dictVars, ctx);
          break;
        }
        case 'Return': {
          const r = stmt as PyReturn;
          if (r.value) {
            const res = this.evalExpr(r.value, mod, fn, env, dictVars, ctx);
            if (res.taint) ret.value = mergeCtxTaint(ret.value, res.taint);
            if (res.dictFields) {
              ret.dictFields = ret.dictFields || new Map();
              for (const [k, v] of res.dictFields.entries()) {
                ret.dictFields.set(k, mergeCtxTaint(ret.dictFields.get(k) || null, v)!);
              }
            }
          }
          break;
        }
        case 'If': {
          const ifn = stmt as PyIf;
          this.evalExpr(ifn.test, mod, fn, env, dictVars, ctx);
          // Recognize URL validation guards: `if url.startswith(("https://", "http://"))` or `if not url_has_allowed_host_and_scheme(url, ...): return`
          const urlGuard = this.extractUrlGuard(ifn.test);
          const thenEnv = new Map(env);
          const elseEnv = new Map(env);
          const thenDicts = new Map(dictVars);
          const elseDicts = new Map(dictVars);
          if (urlGuard) {
            const t = env.get(urlGuard.varName);
            if (t) {
              const guarded = cloneCtxTaint(t);
              guarded.sanitizers.add(urlGuard.tag);
              if (urlGuard.positiveSafe) thenEnv.set(urlGuard.varName, guarded);
              else elseEnv.set(urlGuard.varName, guarded);
            }
          }
          this.walkStmts(ifn.body || [], mod, fn, thenEnv, thenDicts, ctx, ret);
          if (ifn.orelse?.length) {
            this.walkStmts(ifn.orelse, mod, fn, elseEnv, elseDicts, ctx, ret);
          }
          const thenEnds = this.endsBranch(ifn.body || []);
          const elseEnds = this.endsBranch(ifn.orelse || []);
          const nextEnv = thenEnds && !elseEnds ? elseEnv : !thenEnds && elseEnds ? thenEnv : this.mergeEnvMaps(thenEnv, elseEnv);
          env.clear();
          for (const [k, v] of nextEnv.entries()) env.set(k, v);
          for (const [k, d] of thenDicts.entries()) dictVars.set(k, d);
          for (const [k, d] of elseDicts.entries()) if (!dictVars.has(k)) dictVars.set(k, d);
          break;
        }
        case 'For':
        case 'AsyncFor': {
          const fn2 = stmt as PyFor;
          this.evalExpr(fn2.iter, mod, fn, env, dictVars, ctx);
          this.walkStmts(fn2.body || [], mod, fn, env, dictVars, ctx, ret);
          break;
        }
        case 'With':
        case 'AsyncWith': {
          const wn = stmt as PyWith;
          for (const it of wn.items || []) this.evalExpr(it.context_expr, mod, fn, env, dictVars, ctx);
          this.walkStmts(wn.body || [], mod, fn, env, dictVars, ctx, ret);
          break;
        }
        case 'Try':
        case 'TryStar': {
          const tn = stmt as PyTry;
          this.walkStmts(tn.body || [], mod, fn, env, dictVars, ctx, ret);
          for (const h of tn.handlers || []) this.walkStmts(h.body || [], mod, fn, env, dictVars, ctx, ret);
          break;
        }
        default:
          break;
      }
    }
  }

  private endsBranch(stmts: PyAstNode[]): boolean {
    if (!stmts.length) return false;
    const last = stmts[stmts.length - 1];
    if (last._type === 'Return' || last._type === 'Raise') return true;
    if (last._type === 'Expr') {
      const exprVal = (last as PyExprStmt).value;
      if (exprVal._type === 'Call') {
        const short = (getDottedName((exprVal as PyCall).func) || '').split('.').pop() || '';
        if (short === 'abort' || short === 'exit') return true;
      }
    }
    return false;
  }

  private mergeEnvMaps(a: Map<string, PyCtxTaint>, b: Map<string, PyCtxTaint>): Map<string, PyCtxTaint> {
    const out = new Map<string, PyCtxTaint>();
    const keys = new Set([...a.keys(), ...b.keys()]);
    for (const k of keys) {
      const va = a.get(k) || null;
      const vb = b.get(k) || null;
      const m = mergeCtxTaint(va, vb);
      if (m) out.set(k, m);
    }
    return out;
  }

  private extractUrlGuard(test: PyAstNode): { varName: string; tag: TemplateSanitizer; positiveSafe: boolean } | null {
    // `if not url or not re.match(...)`: past it every operand is false; inside `A and B` every one is true.
    if (test._type === 'BoolOp') {
      const { op, values } = test as unknown as { op: string | { _type?: string }; values: PyAstNode[] };
      const all = (typeof op === 'string' ? op : op?._type) === 'And';
      return values.map((v) => this.extractUrlGuard(v)).find((g) => g?.positiveSafe === all) ?? null;
    }
    let negated = false;
    let inner = test;
    if (inner._type === 'UnaryOp') {
      const rawOp = (inner as { op?: unknown }).op;
      const opName = typeof rawOp === 'string' ? rawOp : (rawOp as { _type?: string } | undefined)?._type;
      if (opName === 'Not') {
        negated = true;
        inner = (inner as { operand: PyAstNode }).operand;
      }
    }
    if (inner._type === 'Call') {
      const c = inner as PyCall;
      const dotted = getDottedName(c.func) || '';
      const short = dotted.split('.').pop() || '';
      if (short === 'url_has_allowed_host_and_scheme' || short === 'is_safe_url') {
        const argVar = getDottedName(c.args[0]);
        if (argVar) return { varName: argVar, tag: 'url_allowlist', positiveSafe: !negated };
      }
      if (dotted === 're.match' && /^\^\/\[(?!\^)[\w-]+\]/.test(extractConstString(c.args[0]) || '')) {
        const argVar = getDottedName(c.args[1]);
        if (argVar) return { varName: argVar, tag: 'url_allowlist', positiveSafe: !negated };
      }
      if (short === 'startswith' && c.func._type === 'Attribute') {
        const recv = getDottedName((c.func as { value: PyAstNode }).value);
        const arg0 = c.args[0];
        let checksHttp = false;
        const lit = extractConstString(arg0);
        if (lit && /^(?:https?:\/\/|\/)/.test(lit)) checksHttp = true;
        if (arg0 && (arg0._type === 'Tuple' || arg0._type === 'List')) {
          const elts = (arg0 as PyListOrTuple).elts || [];
          if (elts.every((e) => /^(?:https?:\/\/|\/)/.test(extractConstString(e) || ''))) checksHttp = true;
        }
        if (recv && checksHttp) return { varName: recv, tag: 'url_allowlist', positiveSafe: !negated };
      }
    }
    if (inner._type === 'Compare') {
      const cmp = inner as PyCompare;
      const leftVar = getDottedName(cmp.left);
      const rawOp = cmp.ops?.[0] as unknown;
      const op = typeof rawOp === 'string' ? rawOp : (rawOp as { _type?: string } | undefined)?._type;
      if (leftVar && (op === 'In' || op === 'NotIn')) {
        return {
          varName: leftVar,
          tag: 'strict_allowlist',
          positiveSafe: op === 'In' ? !negated : negated,
        };
      }
    }
    return null;
  }

  private evalExpr(
    node: PyAstNode | null | undefined,
    mod: PyModuleInfo,
    fn: PyFunctionSymbol,
    env: Map<string, PyCtxTaint>,
    dictVars: Map<string, Map<string, PyCtxTaint>>,
    ctx: {
      framework: PythonFrameworkKind;
      depth: number;
      callStack: Set<string>;
      constStrings: Map<string, string>;
    },
  ): { taint: PyCtxTaint | null; dictFields?: Map<string, PyCtxTaint> } {
    if (!node) return { taint: null };
    const line = node.lineno || fn.line;

    // Direct request sources
    const src = this.detectRequestSource(node, mod, line);
    if (src) return { taint: src };

    switch (node._type) {
      case 'Constant':
        return { taint: null };

      case 'Name': {
        const id = (node as PyName).id;
        return { taint: env.get(id) || null, dictFields: dictVars.get(id) };
      }

      case 'Attribute': {
        const dotted = getDottedName(node);
        if (dotted && env.has(dotted)) return { taint: env.get(dotted)! };
        const base = this.evalExpr((node as { value: PyAstNode }).value, mod, fn, env, dictVars, ctx);
        return { taint: base.taint };
      }

      case 'Subscript': {
        const sub = node as PySubscript;
        const baseName = getDottedName(sub.value);
        const key = extractConstString(sub.slice);
        if (baseName && key && dictVars.get(baseName)?.has(key)) {
          return { taint: dictVars.get(baseName)!.get(key)! };
        }
        const base = this.evalExpr(sub.value, mod, fn, env, dictVars, ctx);
        return { taint: base.taint };
      }

      case 'Dict': {
        const d = node as PyDict;
        const fields = new Map<string, PyCtxTaint>();
        let agg: PyCtxTaint | null = null;
        for (let i = 0; i < (d.values || []).length; i++) {
          const kNode = d.keys?.[i];
          const vRes = this.evalExpr(d.values[i], mod, fn, env, dictVars, ctx);
          if (kNode) {
            const keyLit = extractConstString(kNode);
            if (keyLit && vRes.taint) fields.set(keyLit, vRes.taint);
          } else if (vRes.dictFields) {
            // `{**other_dict}` spread
            for (const [sk, sv] of vRes.dictFields.entries()) fields.set(sk, sv);
          }
          agg = mergeCtxTaint(agg, vRes.taint);
        }
        return { taint: agg, dictFields: fields.size > 0 ? fields : undefined };
      }

      case 'BinOp': {
        const bo = node as PyBinOp;
        const l = this.evalExpr(bo.left, mod, fn, env, dictVars, ctx);
        const r = this.evalExpr(bo.right, mod, fn, env, dictVars, ctx);
        return { taint: mergeCtxTaint(l.taint, r.taint) };
      }

      case 'JoinedStr': {
        let agg: PyCtxTaint | null = null;
        for (const p of (node as { values?: PyAstNode[] }).values || []) {
          if (p._type === 'FormattedValue') {
            const v = this.evalExpr((p as { value: PyAstNode }).value, mod, fn, env, dictVars, ctx);
            agg = mergeCtxTaint(agg, v.taint);
          }
        }
        // `f"{BASE_URL}/confirm/{token}"`: the site and scheme are fixed before the outside value starts.
        const [head, next] = (node as { values?: PyAstNode[] }).values || [];
        const base = head?._type === 'FormattedValue' && (getDottedName((head as unknown as { value: PyAstNode }).value) || '').split('.').pop()!;
        if (agg && (/^(?:https?:\/\/[^/]+\/|\/(?!\/))/.test(extractConstString(head) || '') || (base && /^[A-Z][A-Z0-9_]*$/.test(base) && /^[/?#]/.test(extractConstString(next) || '')))) {
          agg = cloneCtxTaint(agg);
          agg.sanitizers.add('url_allowlist');
        }
        return { taint: agg };
      }

      case 'List':
      case 'Tuple':
      case 'Set': {
        let agg: PyCtxTaint | null = null;
        for (const el of (node as PyListOrTuple).elts || []) {
          agg = mergeCtxTaint(agg, this.evalExpr(el, mod, fn, env, dictVars, ctx).taint);
        }
        return { taint: agg };
      }

      case 'Call':
        return this.evalCall(node as PyCall, mod, fn, env, dictVars, ctx);

      default:
        return { taint: null };
    }
  }

  private detectRequestSource(node: PyAstNode, mod: PyModuleInfo, line: number): PyCtxTaint | null {
    const mk = (label: string): PyCtxTaint => {
      const snippet = getPySnippet(mod.parsed.lines, line);
      return {
        certainty: 'definite',
        sourceLabel: label,
        sourceFile: mod.file,
        sourceLine: line,
        sourceSnippet: snippet,
        isMarkedSafe: false,
        sanitizers: new Set(),
        steps: [{ role: 'source', label, file: mod.file, line, snippet }],
      };
    };

    if (node._type === 'Call') {
      const call = node as PyCall;
      const dotted = getDottedName(call.func) || '';
      if (/^request\.(?:args|form|values|headers|cookies|GET|POST|META|COOKIES|query_params|data)\.(?:get|getlist|pop)$/.test(dotted)) {
        const key = extractConstString(call.args[0]);
        return mk(`HTTP input \`${dotted}(${key ? `'${key}'` : ''})\``);
      }
      if (/^request\.(?:get_json|json|get_data)$/.test(dotted)) {
        return mk(`HTTP payload \`${dotted}()\``);
      }
    }
    if (node._type === 'Subscript') {
      const sub = node as PySubscript;
      const base = getDottedName(sub.value) || '';
      const key = extractConstString(sub.slice);
      if (/^request\.(?:args|form|values|json|headers|cookies|GET|POST|META|COOKIES|query_params|data)$/.test(base)) {
        return mk(`HTTP input \`${base}[${key ? `'${key}'` : ''}]\``);
      }
    }
    if (node._type === 'Attribute') {
      const dotted = getDottedName(node) || '';
      if (/^request\.(?:args|form|values|json|headers|cookies|body|GET|POST|META|COOKIES|query_params|data|full_path|url)$/.test(dotted)) {
        return mk(`HTTP input \`${dotted}\``);
      }
    }
    return null;
  }

  private evalCall(
    call: PyCall,
    mod: PyModuleInfo,
    fn: PyFunctionSymbol,
    env: Map<string, PyCtxTaint>,
    dictVars: Map<string, Map<string, PyCtxTaint>>,
    ctx: {
      framework: PythonFrameworkKind;
      depth: number;
      callStack: Set<string>;
      constStrings: Map<string, string>;
    },
  ): { taint: PyCtxTaint | null; dictFields?: Map<string, PyCtxTaint> } {
    const rawDotted = getDottedName(call.func) || '';
    const attrFallback = call.func._type === 'Attribute' ? (call.func as { attr?: string }).attr || '' : '';
    const shortName = (rawDotted ? rawDotted.split('.').pop() : attrFallback) || '';
    const line = call.lineno || fn.line;

    const argResults = (call.args || []).map((a) => this.evalExpr(a, mod, fn, env, dictVars, ctx));
    const kwResults = new Map<string, { taint: PyCtxTaint | null; dictFields?: Map<string, PyCtxTaint> }>();
    let spreadDictFields: Map<string, PyCtxTaint> | undefined;
    let spreadDictTaint: PyCtxTaint | null = null;
    for (const kw of call.keywords || []) {
      const kr = this.evalExpr(kw.value, mod, fn, env, dictVars, ctx);
      if (kw.arg) {
        kwResults.set(kw.arg, kr);
      } else {
        // `**ctx` kwargs unpacking
        if (kr.dictFields) {
          spreadDictFields = spreadDictFields || new Map();
          for (const [k, v] of kr.dictFields.entries()) spreadDictFields.set(k, v);
        }
        spreadDictTaint = mergeCtxTaint(spreadDictTaint, kr.taint);
      }
    }

    // ── Check Template Rendering Sinks ──────────────────────────────────────
    // 1. Flask: `render_template("tmpl.html", bio=bio, **ctx)`
    if (shortName === 'render_template') {
      const tmplArg = call.args[0] || getKeywordArg(call, 'template_name_or_list');
      const tmplName = tmplArg ? extractConstString(tmplArg) || ctx.constStrings.get(getDottedName(tmplArg) || '') || null : null;
      const contextVars = new Map<string, PyCtxTaint>();
      if (spreadDictFields) {
        for (const [k, v] of spreadDictFields.entries()) contextVars.set(k, v);
      }
      for (const [k, kr] of kwResults.entries()) {
        if (k === 'template_name_or_list') continue;
        if (kr.taint) contextVars.set(k, kr.taint);
      }
      this.invocations.push({
        engineHint: 'Jinja2',
        framework: 'Flask',
        templateName: tmplName,
        templateNameTainted: argResults[0]?.taint || null,
        file: mod.file,
        line,
        callSnippet: getPySnippet(mod.parsed.lines, line),
        contextVars,
        contextDictTaint: spreadDictTaint,
        functionName: fn.qualifiedName,
      });
      return { taint: null };
    }

    // 2. Django: `render(request, "tmpl.html", ctx)` / `render_to_response("tmpl.html", ctx)` / `TemplateResponse(request, "tmpl.html", ctx)`
    if (
      (shortName === 'render' && (ctx.framework === 'Django' || mod.imports.has('render') && (mod.imports.get('render')?.rawModule.startsWith('django') ?? false))) ||
      shortName === 'render_to_response' ||
      shortName === 'TemplateResponse'
    ) {
      const isTwoArgFirstTmpl = shortName === 'render_to_response';
      const tmplArg = isTwoArgFirstTmpl
        ? call.args[0] || getKeywordArg(call, 'template_name')
        : call.args[1] || getKeywordArg(call, 'template_name');
      const ctxArgIdx = isTwoArgFirstTmpl ? 1 : 2;
      const ctxRes = argResults[ctxArgIdx] || kwResults.get('context');
      const tmplName = tmplArg ? extractConstString(tmplArg) || ctx.constStrings.get(getDottedName(tmplArg) || '') || null : null;
      const contextVars = new Map<string, PyCtxTaint>();
      if (ctxRes?.dictFields) {
        for (const [k, v] of ctxRes.dictFields.entries()) contextVars.set(k, v);
      }
      this.invocations.push({
        engineHint: 'Django Templates',
        framework: 'Django',
        templateName: tmplName,
        templateNameTainted: (isTwoArgFirstTmpl ? argResults[0]?.taint : extractConstString(call.args[0]) ? null : argResults[1]?.taint) || null,
        file: mod.file,
        line,
        callSnippet: getPySnippet(mod.parsed.lines, line),
        contextVars,
        // Only an opaque context (`request.POST`) taints every name; a literal dict taints its own keys.
        contextDictTaint: ctxRes?.dictFields ? null : ctxRes?.taint || null,
        functionName: fn.qualifiedName,
      });
      return { taint: null };
    }

    // 3. Direct Jinja2 / Django Template object: `env.get_template("x.html").render(bio=bio)` or `tmpl.render({"bio": bio})`
    if (shortName === 'render' && call.func._type === 'Attribute') {
      const recvNode = (call.func as { value: PyAstNode }).value;
      let tmplName: string | null = null;
      let tmplNameTainted: PyCtxTaint | null = null;
      let envVarName: string | undefined;

      // Inline `env.get_template("x.html").render(...)`
      if (recvNode._type === 'Call') {
        const innerCall = recvNode as PyCall;
        const innerDotted = getDottedName(innerCall.func) || '';
        const innerShort = innerDotted.split('.').pop() || '';
        if (innerShort === 'get_template') {
          const arg0 = innerCall.args[0];
          tmplName = arg0 ? extractConstString(arg0) || ctx.constStrings.get(getDottedName(arg0) || '') || null : null;
          tmplNameTainted = this.evalExpr(arg0, mod, fn, env, dictVars, ctx).taint;
          if (innerCall.func._type === 'Attribute') {
            envVarName = getDottedName((innerCall.func as { value: PyAstNode }).value) || undefined;
          }
        }
      } else if (recvNode._type === 'Name') {
        // Variable `tmpl = env.get_template("x.html"); tmpl.render(...)`
        const varName = (recvNode as PyName).id;
        const tracked = ctx.constStrings.get(`__tmpl__${varName}`);
        if (tracked) {
          const [envHint, tName] = tracked.split('::');
          envVarName = envHint || undefined;
          tmplName = tName || null;
        }
      }

      if (tmplName !== null || envVarName) {
        const contextVars = new Map<string, PyCtxTaint>();
        if (argResults[0]?.dictFields) {
          for (const [k, v] of argResults[0].dictFields.entries()) contextVars.set(k, v);
        }
        if (spreadDictFields) {
          for (const [k, v] of spreadDictFields.entries()) contextVars.set(k, v);
        }
        for (const [k, kr] of kwResults.entries()) {
          if (kr.taint) contextVars.set(k, kr.taint);
        }
        const isDjango =
          ctx.framework === 'Django' &&
          !(envVarName && this.envConfig.jinjaEnvAutoescapeByVar.has(envVarName));
        this.invocations.push({
          engineHint: isDjango ? 'Django Templates' : 'Jinja2',
          framework: ctx.framework,
          templateName: tmplName,
          templateNameTainted: tmplNameTainted,
          envVarName,
          file: mod.file,
          line,
          callSnippet: getPySnippet(mod.parsed.lines, line),
          contextVars,
          contextDictTaint: argResults[0]?.dictFields ? null : argResults[0]?.taint || spreadDictTaint,
          functionName: fn.qualifiedName,
        });
        return { taint: null };
      }
    }

    // Track `tmpl = env.get_template("x.html")` so subsequent `tmpl.render(...)` resolves
    if (shortName === 'get_template') {
      const arg0 = call.args[0];
      const tName = arg0 ? extractConstString(arg0) || ctx.constStrings.get(getDottedName(arg0) || '') || '' : '';
      const envName =
        call.func._type === 'Attribute' ? getDottedName((call.func as { value: PyAstNode }).value) || '' : '';
      // Encode into a pseudo const string if assigned by caller; handled via return? Simpler: store on fn scope
      void envName;
      void tName;
    }

    // ── Recognise Sanitizers & Safe-Marking Wrappers ────────────────────────
    if (shortName === 'Markup' || shortName === 'mark_safe' || shortName === 'SafeString' || shortName === 'SafeText') {
      const t0 = argResults[0]?.taint;
      if (t0) {
        if (t0.sanitizers.has('html_escape') || t0.sanitizers.has('int_cast')) {
          return { taint: t0 };
        }
        const copy = cloneCtxTaint(t0, {
          role: 'propagator',
          label: `Marked raw HTML safe via \`${rawDotted || shortName}()\``,
          file: mod.file,
          line,
          snippet: getPySnippet(mod.parsed.lines, line),
        });
        copy.isMarkedSafe = true;
        copy.markSafeCall = {
          label: rawDotted || shortName,
          file: mod.file,
          line,
          snippet: getPySnippet(mod.parsed.lines, line),
        };
        return { taint: copy };
      }
      return { taint: null };
    }

    if (shortName === 'int' || shortName === 'float' || shortName === 'bool' || shortName === 'UUID') {
      const t0 = argResults[0]?.taint;
      if (!t0) return { taint: null };
      const copy = cloneCtxTaint(t0);
      copy.sanitizers.add('int_cast');
      return { taint: copy };
    }

    if (shortName === 'escape' || shortName === 'clean' || shortName === 'format_html') {
      const t0 = argResults[0]?.taint;
      if (!t0) return { taint: null };
      const copy = cloneCtxTaint(t0);
      copy.sanitizers.add('html_escape');
      return { taint: copy };
    }

    // Track `ctx.update({...})` / `ctx.update(k=v)` dictionary mutations
    if (shortName === 'update' && call.func._type === 'Attribute') {
      const recvName = getDottedName((call.func as { value: PyAstNode }).value);
      if (recvName) {
        const map = dictVars.get(recvName) || new Map<string, PyCtxTaint>();
        let changed = false;
        if (argResults[0]?.dictFields) {
          for (const [k, v] of argResults[0].dictFields.entries()) {
            map.set(k, v);
            changed = true;
          }
        }
        for (const [k, kr] of kwResults.entries()) {
          if (kr.taint) {
            map.set(k, kr.taint);
            changed = true;
          }
        }
        if (changed) dictVars.set(recvName, map);
      }
      return { taint: null };
    }

    // String propagators (`.format`, `.strip`, `.lower`, etc.)
    if (
      shortName === 'format' ||
      shortName === 'format_map' ||
      shortName === 'strip' ||
      shortName === 'lower' ||
      shortName === 'upper' ||
      shortName === 'replace' ||
      shortName === 'join' ||
      shortName === 'get' ||
      // Removing a few patterns leaves the rest of the text; `[^a-z]` and whole-tag patterns are the ones that clean.
      (rawDotted === 're.sub' && !/^\(?(?:\[\^|\\W|<\.|<\[\^)/.test(extractConstString(call.args[0]) ?? ''))
    ) {
      let recvT: PyCtxTaint | null = null;
      if (call.func._type === 'Attribute') {
        recvT = this.evalExpr((call.func as { value: PyAstNode }).value, mod, fn, env, dictVars, ctx).taint;
      }
      let agg = recvT;
      for (const ar of argResults) agg = mergeCtxTaint(agg, ar.taint);
      for (const kr of kwResults.values()) agg = mergeCtxTaint(agg, kr.taint);
      return { taint: agg };
    }

    // ── Inter-Procedural Helper Resolution (e.g. view -> helper -> render_template / build_context) ──
    const anyTainted =
      argResults.some((r) => r.taint !== null || (r.dictFields && r.dictFields.size > 0)) ||
      Array.from(kwResults.values()).some((r) => r.taint !== null || (r.dictFields && r.dictFields.size > 0));

    if (rawDotted && anyTainted && ctx.depth < MAX_PY_HELPER_DEPTH) {
      const resolved = resolvePythonCallable(this.graph, mod.file, rawDotted, fn.className);
      if (resolved.fn && !ctx.callStack.has(resolved.fn.id)) {
        const callee = resolved.fn;
        const calleeEnv = new Map<string, PyCtxTaint>();
        const calleeDicts = new Map<string, Map<string, PyCtxTaint>>();
        const startIdx = callee.params[0] === 'self' || callee.params[0] === 'cls' ? 1 : 0;
        for (let i = 0; i < argResults.length; i++) {
          const pName = callee.params[startIdx + i];
          if (!pName) continue;
          if (argResults[i].taint) {
            calleeEnv.set(
              pName,
              cloneCtxTaint(argResults[i].taint!, {
                role: 'propagator',
                label: `Passed as \`${pName}\` to \`${callee.qualifiedName}\``,
                file: mod.file,
                line,
                snippet: getPySnippet(mod.parsed.lines, line),
              }),
            );
          }
          if (argResults[i].dictFields) calleeDicts.set(pName, argResults[i].dictFields!);
        }
        for (const [kwName, kr] of kwResults.entries()) {
          if (kr.taint) calleeEnv.set(kwName, kr.taint);
          if (kr.dictFields) calleeDicts.set(kwName, kr.dictFields);
        }
        const nextStack = new Set(ctx.callStack);
        nextStack.add(callee.id);
        const ret = this.walkFunction(callee, calleeEnv, calleeDicts, {
          framework: ctx.framework,
          depth: ctx.depth + 1,
          callStack: nextStack,
          constStrings: new Map(),
        });
        if (ret.dictFields) this.helperReturnDicts.set(callee.id, ret.dictFields);
        return { taint: ret.value, dictFields: ret.dictFields };
      }
    }

    return { taint: null };
  }
}

// ── Template Resolution & Cross-Template Graph Analysis ──────────────────────

function resolveTemplatePath(
  templateName: string,
  parsedByPath: Map<string, ParsedTemplateFile>,
  referrerFile?: string,
): ParsedTemplateFile | undefined {
  const norm = templateName.replace(/\\/g, '/').replace(/^\/+/, '');
  if (parsedByPath.has(norm)) return parsedByPath.get(norm);

  // Try relative to referrer directory first
  if (referrerFile) {
    const refDir = referrerFile.includes('/') ? referrerFile.slice(0, referrerFile.lastIndexOf('/')) : '';
    const relCandidate = refDir ? `${refDir}/${norm}` : norm;
    if (parsedByPath.has(relCandidate)) return parsedByPath.get(relCandidate);
  }

  // Try standard Flask/Django `templates/<norm>` and `<app>/templates/<norm>`
  for (const [filePath, parsed] of parsedByPath.entries()) {
    const normFile = filePath.replace(/\\/g, '/');
    if (
      normFile === `templates/${norm}` ||
      normFile === `template/${norm}` ||
      normFile.endsWith(`/templates/${norm}`) ||
      normFile.endsWith(`/template/${norm}`) ||
      normFile.endsWith(`/${norm}`)
    ) {
      return parsed;
    }
  }
  return undefined;
}

function getEffectiveAutoescape(
  inv: RenderInvocation,
  templatePath: string,
  envConfig: TemplateEnvironmentConfig,
): { engine: TemplateEngineKind; state: TemplateAutoescapeState; evidence: string } {
  const lower = templatePath.toLowerCase();
  const isHtmlExt = /\.(?:html|htm|xml|xhtml|svg)$/.test(lower);

  if (inv.envVarName && envConfig.jinjaEnvAutoescapeByVar.has(inv.envVarName)) {
    const info = envConfig.jinjaEnvAutoescapeByVar.get(inv.envVarName)!;
    return { engine: 'Jinja2', state: info.state, evidence: info.evidence };
  }

  if (inv.engineHint === 'Django Templates') {
    return {
      engine: 'Django Templates',
      state: envConfig.djangoAutoescape,
      evidence: envConfig.djangoEvidence,
    };
  }

  if (inv.engineHint === 'Jinja2') {
    if (inv.framework === 'Flask') {
      if (envConfig.flaskAutoescape !== 'enabled') {
        return { engine: 'Jinja2', state: envConfig.flaskAutoescape, evidence: envConfig.flaskEvidence };
      }
      // Flask enables autoescape by default for .html/.htm/.xml/.xhtml, NOT arbitrary extensions like .txt
      if (isHtmlExt || /\.(?:j2|jinja|jinja2)$/.test(lower)) {
        return {
          engine: 'Jinja2',
          // `mail.txt.j2` is no page.
          state: isHtmlExt ? 'enabled' : envConfig.flaskByExtension && !/\.(?!x?html?\.|xml\.)\w+\.\w+$/.test(lower) ? 'disabled' : 'unresolved',
          evidence: isHtmlExt || envConfig.flaskByExtension
            ? envConfig.flaskEvidence
            : `Flask default select_autoescape only guarantees autoescaping for .html/.htm/.xml/.xhtml; autoescaping for \`${templatePath}\` depends on app.jinja_options configuration.`,
        };
      }
    }
    // Check if there is a single standalone Environment config in the project
    if (envConfig.jinjaEnvAutoescapeByVar.size === 1) {
      const only = Array.from(envConfig.jinjaEnvAutoescapeByVar.values())[0];
      return { engine: 'Jinja2', state: only.state, evidence: only.evidence };
    }
    return {
      engine: 'Jinja2',
      state: 'unresolved',
      evidence: 'Jinja2 Environment autoescape setting was not statically observed for this template render call.',
    };
  }

  return {
    engine: envConfig.defaultEngine,
    state: 'unresolved',
    evidence: 'Template engine autoescape configuration could not be statically established.',
  };
}

function buildContextSpecificRemediation(
  context: TemplateSinkContext,
  engine: TemplateEngineKind,
  attrName?: string,
): { guidance: string; afterCode: string } {
  switch (context) {
    case 'raw_html':
      return {
        guidance:
          engine === 'Django Templates'
            ? 'Remove the `|safe` filter, `{% autoescape off %}`, or `mark_safe()` on untrusted values so Django auto-escapes HTML entities. If rich HTML is required, sanitize with an allowlist library (`nh3.clean` or `bleach.clean`) before marking safe.'
            : 'Remove `|safe`, `{% autoescape false %}`, or `Markup()` on untrusted values and ensure Jinja2 `select_autoescape(["html", "xml"])` is enabled. If rich HTML is required, sanitize with `nh3.clean()` / `bleach.clean()` first.',
        afterCode: `<div>{{ user_bio }}</div>`,
      };
    case 'url_attribute':
      return {
        guidance: `Validate the URL scheme in Python before rendering into \`${attrName || 'href'}\` (allow only \`https://\`, \`http://\`, or relative paths starting with \`/\`), because HTML auto-escaping does not block \`javascript:\` or \`data:\` URIs.`,
        afterCode: `if not url.startswith(("https://", "http://", "/")):\n    url = "/"\n# Template:\n<a href="{{ url }}">Link</a>`,
      };
    case 'javascript':
      return {
        guidance:
          engine === 'Django Templates'
            ? 'Never interpolate untrusted data directly into `<script>` blocks or inline `on*=` event handlers. Serialize data with Django’s `{{ value|json_script:"data-id" }}` and read it via `JSON.parse(document.getElementById("data-id").textContent)`.'
            : 'Never interpolate untrusted data directly into `<script>` blocks or inline `on*=` handlers. Use Jinja2’s `{{ value|tojson }}` inside `<script>` or pass values via escaped `data-*` attributes and attach event listeners in external JS.',
        afterCode:
          engine === 'Django Templates'
            ? `{{ user_payload|json_script:"user-data" }}`
            : `<script>const payload = {{ user_payload | tojson }};</script>`,
      };
    case 'css':
      return {
        guidance:
          'Avoid interpolating untrusted input into `<style>` blocks or `style=` attributes. Restrict values against a strict allowlist of CSS tokens or predefined CSS classes.',
        afterCode: `<div class="theme-{{ validated_theme_key }}">...</div>`,
      };
    case 'html_attribute':
      return {
        guidance:
          'Always enclose HTML attribute values in double quotes (`attr="{{ value }}"`) when auto-escaping is active so spaces cannot break out into new event-handler attributes.',
        afterCode: `<input name="query" value="{{ search_term }}">`,
      };
    default:
      return {
        guidance:
          'Ensure HTML auto-escaping is enabled for all rendered HTML templates (`select_autoescape(["html", "xml"])` in Jinja2 or Django’s default `DjangoTemplates` backend).',
        afterCode: `env = Environment(loader=FileSystemLoader("templates"), autoescape=select_autoescape(["html", "xml"]))`,
      };
  }
}

// ── Main Entry Point ─────────────────────────────────────────────────────────

export function runPythonTemplateAnalysis(
  allFiles: IngestedFile[],
  graph: PythonProjectGraph,
): PythonTemplateAnalysisResult {
  const totalStart = Date.now();
  const budgetExhaustionReasons: string[] = [];
  const parseFailures: { file: string; line?: number; message: string }[] = [];

  // 1. Discover template candidates
  const tDisc = Date.now();
  const candidates = allFiles.filter((f) => isTemplateCandidatePath(f.path));
  const envConfig = inferTemplateEnvironmentConfig(graph);
  const discoveryMs = Date.now() - tDisc;

  // 2. Parse discovered templates (bounded & resilient)
  const tParse = Date.now();
  const parsedByPath = new Map<string, ParsedTemplateFile>();
  let templatesParsedSuccessfully = 0;
  let templatesParsedUnsuccessfully = 0;
  let templatesDiscovered = 0;

  for (const file of candidates) {
    // Only include HTML files that live in templates/ OR actually contain Jinja2/Django template delimiters
    const isExplicitTemplateExt = /\.(?:j2|jinja|jinja2)$/i.test(file.path);
    const looksTemplate = isExplicitTemplateExt || isInTemplatesDir(file.path) || hasTemplateDelimiters(file.content);
    if (!looksTemplate) continue;

    templatesDiscovered++;
    if (parsedByPath.size >= MAX_TEMPLATES_ANALYZED) {
      budgetExhaustionReasons.push(
        `Template analysis cap (${MAX_TEMPLATES_ANALYZED} templates) reached; remaining templates skipped.`,
      );
      break;
    }

    try {
      const parsed = parseTemplateFile(file);
      parsedByPath.set(file.path.replace(/\\/g, '/'), parsed);
      if (parsed.ok) {
        templatesParsedSuccessfully++;
      } else {
        templatesParsedUnsuccessfully++;
        for (const pe of parsed.parseErrors.slice(0, 3)) {
          parseFailures.push({ file: file.path, line: pe.line, message: pe.message });
        }
      }
    } catch (err) {
      templatesParsedUnsuccessfully++;
      parseFailures.push({
        file: file.path,
        message: err instanceof Error ? err.message : String(err),
      });
    }
  }
  const parsingMs = Date.now() - tParse;

  // 3. Extract render calls & cross-file context taint from Python modules
  const tFlow = Date.now();
  const extractor = new PythonRenderContextExtractor(graph, envConfig);
  const invocations = extractor.extract();

  const detections: RawDetection[] = [];
  const emittedKeys = new Set<string>();
  let templateInheritanceResolved = 0;
  let unresolvedDynamicTemplates = 0;
  let findingsSuppressedBySanitizer = 0;
  let flowsEvaluated = 0;
  // Expressions whose value was traced from Python (reported or sanitized).
  const tracedExprs = new Set<string>();

  const evalTemplate = (
    tmpl: ParsedTemplateFile,
    inv: RenderInvocation,
    contextVars: Map<string, PyCtxTaint>,
    autoInfo: { engine: TemplateEngineKind; state: TemplateAutoescapeState; evidence: string },
    visited: Set<string>,
    chain: string[],
    depth: number,
  ) => {
    if (depth > MAX_TEMPLATE_GRAPH_DEPTH) {
      budgetExhaustionReasons.push(
        `Template inheritance/include depth cap (${MAX_TEMPLATE_GRAPH_DEPTH}) reached at ${tmpl.file}.`,
      );
      return;
    }
    if (visited.has(tmpl.file)) {
      budgetExhaustionReasons.push(
        `Circular template reference detected involving ${tmpl.file} (${[...chain, tmpl.file].join(' -> ')}).`,
      );
      return;
    }
    visited.add(tmpl.file);
    const nextChain = [...chain, tmpl.file];

    // Build effective variable lookup including `{% for item in items %}` loop aliases
    const resolveExprTaint = (expr: ParsedTemplateExpr): PyCtxTaint | null => {
      if (!expr.baseVar) return null;
      if (contextVars.has(expr.baseVar)) return contextVars.get(expr.baseVar)!;
      // Check active loop bindings covering this line
      for (const lb of tmpl.loopBindings) {
        if (expr.line >= lb.startLine && expr.line <= lb.endLine && expr.baseVar === lb.itemVar) {
          if (contextVars.has(lb.iterVar)) return contextVars.get(lb.iterVar)!;
        }
      }
      // Fallback: if entire context dict was tainted (`render(request, "x.html", request.POST)`)
      if (inv.contextDictTaint && !['csrf_token', 'request', 'session', 'url_for', 'static', 'loop'].includes(expr.baseVar)) {
        return inv.contextDictTaint;
      }
      return null;
    };

    const inspectExpressions = (
      exprList: ParsedTemplateExpr[],
      targetTmpl: ParsedTemplateFile,
      localVarMap?: Map<string, PyCtxTaint>,
      macroChain?: string[],
    ) => {
      for (const expr of exprList) {
        if (flowsEvaluated >= MAX_TEMPLATE_FLOWS) {
          budgetExhaustionReasons.push(`Template data-flow budget (${MAX_TEMPLATE_FLOWS}) reached.`);
          return;
        }

        // Handle macro invocation `{{ render_card(user_bio) }}` or `{{ m.render_card(user_bio) }}`
        if (expr.macroCall) {
          const macroTaintArgs = expr.macroCall.args.map((argExpr) => {
            const m = argExpr.match(/^([A-Za-z_][A-Za-z0-9_]*)/);
            const argName = m ? m[1] : '';
            return (localVarMap?.get(argName) || contextVars.get(argName)) || null;
          });
          if (macroTaintArgs.some(Boolean)) {
            const callName = expr.macroCall.name;
            let macroDef: ParsedTemplateMacro | undefined = targetTmpl.macros.get(callName);
            let macroOwnerTmpl: ParsedTemplateFile = targetTmpl;

            if (!macroDef) {
              for (const mi of targetTmpl.macroImports) {
                const importedTmpl = resolveTemplatePath(mi.sourceFile, parsedByPath, targetTmpl.file);
                if (!importedTmpl) continue;
                if (mi.importedNames[callName]) {
                  const origName = mi.importedNames[callName];
                  if (importedTmpl.macros.has(origName)) {
                    macroDef = importedTmpl.macros.get(origName);
                    macroOwnerTmpl = importedTmpl;
                    templateInheritanceResolved++;
                    break;
                  }
                } else if (mi.namespaceAlias && callName.startsWith(`${mi.namespaceAlias}.`)) {
                  const origName = callName.slice(mi.namespaceAlias.length + 1);
                  if (importedTmpl.macros.has(origName)) {
                    macroDef = importedTmpl.macros.get(origName);
                    macroOwnerTmpl = importedTmpl;
                    templateInheritanceResolved++;
                    break;
                  }
                }
              }
            }

            if (macroDef) {
              const macroEnv = new Map<string, PyCtxTaint>();
              for (let idx = 0; idx < macroDef.params.length; idx++) {
                if (macroTaintArgs[idx]) macroEnv.set(macroDef.params[idx], macroTaintArgs[idx]!);
              }
              inspectExpressions(macroDef.expressions, macroOwnerTmpl, macroEnv, [
                ...(macroChain || nextChain),
                `${macroOwnerTmpl.file}#macro:${macroDef.name}`,
              ]);
              continue;
            }
          }
        }

        const taint = localVarMap ? localVarMap.get(expr.baseVar) || null : resolveExprTaint(expr);
        if (!taint) continue;
        flowsEvaluated++;
        tracedExprs.add(`${targetTmpl.file}:${expr.line}:${expr.fullVarPath}`);

        // Universal numeric / allowlist / explicit filter sanitization checks
        if (
          taint.sanitizers.has('int_cast') ||
          taint.sanitizers.has('strict_allowlist') ||
          expr.filters.includes('int') ||
          expr.filters.includes('float') ||
          expr.filters.includes('length')
        ) {
          findingsSuppressedBySanitizer++;
          continue;
        }

        const hasSafeFilter = expr.filters.includes('safe');
        const hasEscapeFilter =
          expr.filters.includes('escape') ||
          expr.filters.includes('e') ||
          expr.filters.includes('force_escape') ||
          expr.filters.includes('urlencode');
        const hasJsonFilter = expr.filters.includes('tojson') || expr.filters.includes('json_script');
        const hasEscapeJsFilter = expr.filters.includes('escapejs');

        // Determine vulnerability & exact classification per context
        let effectiveContext: TemplateSinkContext = expr.context;
        let autoescapeState: TemplateAutoescapeState = autoInfo.state;
        let autoescapeEvidence = autoInfo.evidence;
        let severity: Severity = 'High';
        let confidence: Confidence = taint.certainty === 'definite' ? 'High' : 'Medium';
        let verificationStatus: VerificationStatus =
          taint.certainty === 'definite' ? 'Confirmed' : 'Strong Evidence';
        let title = '';
        let description = '';
        const analysisLimitations: string[] = [];

        if (expr.context === 'javascript') {
          const safeEscapeJsInQuotedString =
            hasEscapeJsFilter &&
            expr.isInsideJsString &&
            !hasSafeFilter &&
            expr.autoescapeOverride !== 'off' &&
            autoInfo.state !== 'disabled';
          if (hasJsonFilter || safeEscapeJsInQuotedString) {
            findingsSuppressedBySanitizer++;
            continue;
          }
          title = expr.attributeName
            ? `${autoInfo.engine} Cross-Site Scripting (XSS) in Inline Event Handler (\`${expr.attributeName}\`)`
            : `${autoInfo.engine} Cross-Site Scripting (XSS) in JavaScript Context`;
          description = expr.attributeName
            ? `Untrusted input from ${taint.sourceLabel} is interpolated into inline JavaScript event-handler attribute \`${expr.attributeName}\` at \`${targetTmpl.file}:${expr.line}\`. Ordinary HTML auto-escaping is decoded by the browser HTML parser before JavaScript execution and does not prevent JS string/statement breakout.`
            : `Untrusted input from ${taint.sourceLabel} is rendered directly into a JavaScript context (\`<script>\` block or JS template) at \`${targetTmpl.file}:${expr.line}\` without safe JSON serialization (\`|tojson\` / \`|json_script\`). Standard HTML auto-escaping does not prevent JavaScript breakout.`;
          autoescapeState = hasSafeFilter || expr.autoescapeOverride === 'off' ? 'bypassed' : autoInfo.state;
        } else if (
          expr.context === 'url_attribute' &&
          // A fixed URL prefix only fixes the scheme; unescaped output can still close the quote.
          !((expr.hasSafeUrlPrefix || taint.sanitizers.has('url_allowlist')) && (hasSafeFilter || expr.autoescapeOverride === 'off' || taint.isMarkedSafe))
        ) {
          if (
            taint.sanitizers.has('url_allowlist') ||
            expr.hasSafeUrlPrefix ||
            expr.filters.includes('urlencode') ||
            (expr.macroCall && !hasSafeFilter && buildsOwnUrl(graph, expr.macroCall.name))
          ) {
            findingsSuppressedBySanitizer++;
            continue;
          }
          title = `${autoInfo.engine} Unsafe URL Attribute Injection (\`${expr.attributeName || 'href'}\`)`;
          description = `Untrusted input from ${taint.sourceLabel} controls the start of URL attribute \`${expr.attributeName || 'href'}\` in \`${targetTmpl.file}:${expr.line}\` without scheme validation. HTML auto-escaping does not block \`javascript:\` or \`data:\` URIs.`;
          severity = 'High';
          // `item.url` of an object built from input may be an address the project composed itself.
          const direct = taint.certainty === 'definite' && (!expr.fullVarPath.includes('.') || expr.baseVar === 'request');
          confidence = direct ? 'High' : 'Medium';
          verificationStatus = direct ? 'Confirmed' : 'Strong Evidence';
        } else if (expr.context === 'css') {
          title = `${autoInfo.engine} CSS Injection via Untrusted Style Interpolation`;
          description = `Untrusted input from ${taint.sourceLabel} is interpolated into a CSS context (${expr.attributeName ? `\`style=\` attribute` : '`<style>` block'}) at \`${targetTmpl.file}:${expr.line}\`, where HTML escaping does not prevent CSS injection or data exfiltration.`;
          severity = 'Medium';
          confidence = 'Medium';
          verificationStatus = 'Strong Evidence';
        } else if (expr.context === 'html_attribute') {
          if (expr.isUnquotedAttr) {
            title = `${autoInfo.engine} Unquoted HTML Attribute Injection (\`${expr.attributeName || 'attr'}\`)`;
            description = `Untrusted input from ${taint.sourceLabel} is rendered into an unquoted HTML attribute \`${expr.attributeName || 'attr'}\` at \`${targetTmpl.file}:${expr.line}\`. HTML entity escaping does not escape whitespace, allowing injection of new event-handler attributes.`;
            severity = 'High';
            confidence = 'High';
            verificationStatus = 'Strong Evidence';
          } else if (hasSafeFilter || expr.autoescapeOverride === 'off' || autoInfo.state === 'disabled' || taint.isMarkedSafe) {
            if (taint.sanitizers.has('html_escape') || hasEscapeFilter) {
              findingsSuppressedBySanitizer++;
              continue;
            }
            effectiveContext = 'raw_html';
            autoescapeState = hasSafeFilter || taint.isMarkedSafe ? 'bypassed' : 'disabled';
            title = `${autoInfo.engine} Unescaped HTML Attribute XSS`;
            description = `Untrusted input from ${taint.sourceLabel} is rendered into attribute \`${expr.attributeName || 'attr'}\` at \`${targetTmpl.file}:${expr.line}\` with auto-escaping disabled or bypassed.`;
          } else if (autoInfo.state === 'unresolved') {
            severity = 'Medium';
            confidence = 'Medium';
            verificationStatus = 'Needs Review';
            title = `${autoInfo.engine} Template Output with Unresolved Autoescape Configuration`;
            description = `Untrusted input from ${taint.sourceLabel} reaches attribute \`${expr.attributeName || 'attr'}\` at \`${targetTmpl.file}:${expr.line}\`, but template auto-escaping could not be statically verified.`;
            analysisLimitations.push(autoInfo.evidence);
          } else {
            // Quoted attribute with autoescape ON and no |safe -> SAFE!
            findingsSuppressedBySanitizer++;
            continue;
          }
        } else {
          // `html_text` or `raw_html`
          const bypassViaSafe = hasSafeFilter;
          const bypassViaBlock = expr.autoescapeOverride === 'off';
          const bypassViaPython = taint.isMarkedSafe;
          const disabledViaEnv = autoInfo.state === 'disabled' && expr.autoescapeOverride !== 'on';

          if (!bypassViaSafe && !bypassViaBlock && !bypassViaPython && !disabledViaEnv) {
            if (autoInfo.state === 'unresolved' && !hasEscapeFilter && !taint.sanitizers.has('html_escape')) {
              severity = 'Medium';
              confidence = 'Medium';
              verificationStatus = 'Needs Review';
              title = `${autoInfo.engine} Template Output with Unresolved Autoescape Configuration`;
              description = `Untrusted input from ${taint.sourceLabel} is rendered in \`${targetTmpl.file}:${expr.line}\` (\`{{ ${expr.rawExpr} }}\`), and auto-escaping state could not be statically confirmed.`;
              analysisLimitations.push(autoInfo.evidence);
            } else {
              // Autoescaped HTML text -> SAFE negative control!
              findingsSuppressedBySanitizer++;
              continue;
            }
          } else {
            const escapedFirst = expr.filters.findIndex((f) => f === 'escape' || f === 'e' || f === 'force_escape') < expr.filters.indexOf('safe');
            if (taint.sanitizers.has('html_escape') || (hasEscapeFilter && (!bypassViaSafe || escapedFirst))) {
              findingsSuppressedBySanitizer++;
              continue;
            }
            effectiveContext = 'raw_html';
            if (bypassViaSafe) {
              autoescapeState = 'bypassed';
              autoescapeEvidence = `Template explicitly bypasses auto-escaping with \`|safe\` filter at ${targetTmpl.file}:${expr.line}.`;
              title = `${autoInfo.engine} Cross-Site Scripting (XSS) via \`|safe\` Filter`;
              description = `Untrusted input from ${taint.sourceLabel} flows from \`${inv.file}:${inv.line}\` into \`${targetTmpl.file}:${expr.line}\` where the \`|safe\` filter disables HTML auto-escaping.`;
            } else if (bypassViaBlock) {
              autoescapeState = 'disabled';
              autoescapeEvidence = `Template disables auto-escaping inside \`{% autoescape off/false %}\` block at ${targetTmpl.file}:${expr.line}.`;
              title = `${autoInfo.engine} Cross-Site Scripting (XSS) Inside \`{% autoescape off %}\` Block`;
              description = `Untrusted input from ${taint.sourceLabel} flows into \`${targetTmpl.file}:${expr.line}\` inside a block that disables template auto-escaping.`;
            } else if (bypassViaPython) {
              autoescapeState = 'bypassed';
              autoescapeEvidence = `Python code marks value safe via \`${taint.markSafeCall?.label || 'mark_safe/Markup'}()\` before template rendering (${taint.markSafeCall?.file || inv.file}:${taint.markSafeCall?.line || inv.line}).`;
              title = `${autoInfo.engine} Cross-Site Scripting (XSS) via Pre-Marked Raw HTML in Template`;
              description = `Untrusted input from ${taint.sourceLabel} is wrapped in \`${taint.markSafeCall?.label || 'mark_safe/Markup'}()\` and rendered into \`${targetTmpl.file}:${expr.line}\`, bypassing template auto-escaping.`;
            } else {
              autoescapeState = 'disabled';
              title = `${autoInfo.engine} Cross-Site Scripting (XSS) with Autoescaping Disabled`;
              description = `Untrusted input from ${taint.sourceLabel} is rendered into \`${targetTmpl.file}:${expr.line}\` while template auto-escaping is disabled (${autoInfo.evidence}).`;
            }
          }
        }

        // One setting decides this for every template the module renders, so it is reported once.
        const unsettled = title.endsWith('with Unresolved Autoescape Configuration') ||
          (inv.framework === 'Flask' && envConfig.flaskByExtension && autoescapeState === 'disabled' && expr.autoescapeOverride !== 'off');
        const dedupKey = unsettled ? `autoescape-setting:${inv.file}` : `${targetTmpl.file}:${expr.line}:${effectiveContext}:${expr.baseVar}`;
        if (emittedKeys.has(dedupKey)) continue;
        emittedKeys.add(dedupKey);

        const pyMod = graph.modules.get(inv.file);
        const pyContent = pyMod ? pyMod.parsed.lines.join('\n') : '';
        const tmplContent = targetTmpl.lines.join('\n');

        const tmplEvidence = buildCodeEvidence(
          { path: targetTmpl.file, content: tmplContent, size: Buffer.byteLength(tmplContent, 'utf8') },
          expr.line,
          'Python Template Security Analyzer',
          { note: `${autoInfo.engine} sink (${effectiveContext}) — ${autoescapeEvidence}` },
        );
        const pyEvidence = pyMod
          ? buildCodeEvidence(
              { path: inv.file, content: pyContent, size: Buffer.byteLength(pyContent, 'utf8') },
              inv.line,
              'Python Template Security Analyzer',
              { note: `Template render call passing tainted context variable \`${expr.baseVar}\` from ${taint.sourceLabel}` },
            )
          : undefined;

        const taintPath: TaintStep[] = [
          ...taint.steps,
          {
            role: 'propagator',
            label: `Rendered into template \`${inv.templateName || targetTmpl.file}\` via \`${inv.functionName}\``,
            file: inv.file,
            line: inv.line,
            snippet: inv.callSnippet,
          },
          {
            role: 'sink',
            label: `${autoInfo.engine} ${effectiveContext} sink \`{{ ${expr.rawExpr} }}\``,
            file: targetTmpl.file,
            line: expr.line,
            snippet: expr.snippet,
          },
        ];

        const rem = buildContextSpecificRemediation(effectiveContext, autoInfo.engine, expr.attributeName);

        detections.push({
          ruleId: 'PY-TEMPLATE-XSS',
          vulnFamily: 'xss',
          sinkKey: `template-xss:${targetTmpl.file}@${expr.line}:${expr.baseVar}`,
          title,
          description,
          vulnerabilityCategory: 'Cross-Site Scripting (XSS)',
          cweId: 'CWE-79',
          owaspCategory: 'A03:2021 - Injection',
          severity,
          confidence,
          verificationStatus,
          verificationRationale: `Cross-file Python-to-template taint analysis traced ${taint.sourceLabel} (${taint.sourceFile}:${taint.sourceLine}) through ${inv.file}:${inv.line} into ${autoInfo.engine} sink at ${targetTmpl.file}:${expr.line} (${effectiveContext}; autoescape=${autoescapeState}).`,
          engine: 'Python Template Security Analyzer',
          file: targetTmpl.file,
          line: expr.line,
          evidence: tmplEvidence,
          additionalEvidence: pyEvidence ? [pyEvidence] : undefined,
          perspectives: getRulePerspectives('PY-TEMPLATE-XSS'),
          userFriendlyExplanation: description,
          technicalExplanation: `${description} ${autoescapeEvidence}`,
          attackScenario:
            effectiveContext === 'url_attribute'
              ? `An attacker supplies \`javascript:alert(document.domain)\` to ${taint.sourceLabel}; when rendered into \`${expr.attributeName || 'href'}\` in \`${targetTmpl.file}:${expr.line}\`, clicking the link executes script in the victim's browser.`
              : effectiveContext === 'javascript'
                ? `An attacker supplies a payload containing quotes/script-closing syntax via ${taint.sourceLabel}; because it lands in a JavaScript context at \`${targetTmpl.file}:${expr.line}\`, it breaks out and executes arbitrary JavaScript.`
                : `An attacker submits HTML/script markup via ${taint.sourceLabel}; because auto-escaping is ${autoescapeState} at \`${targetTmpl.file}:${expr.line}\`, the browser executes the injected script in victims' sessions.`,
          potentialImpact:
            'Session hijacking, credential theft, unauthorized actions executed in the victim’s browser, and defacement.',
          recommendedRemediation: rem.guidance,
          remediationExample: {
            beforeLabel: `${autoInfo.engine} — ${effectiveContext}`,
            afterCode: rem.afterCode,
          },
          verificationMethod:
            'Render the view with context-appropriate XSS test probes (HTML tags, `javascript:` URI, or quote/script breakout) in an automated test and confirm proper context-specific encoding or rejection.',
          references: [
            {
              standard: 'CWE',
              id: 'CWE-79',
              label: 'Improper Neutralization of Input During Web Page Generation (XSS)',
              url: 'https://cwe.mitre.org/data/definitions/79.html',
            },
            {
              standard: 'OWASP',
              id: 'A03:2021',
              label: 'Injection / XSS Prevention Cheat Sheet',
              url: 'https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html',
            },
          ],
          affectedComponents: [targetTmpl.file, inv.file],
          taintPath,
          language: 'python',
          framework: inv.framework,
          templateMetadata: {
            engine: autoInfo.engine,
            templateFile: targetTmpl.file,
            templateLine: expr.line,
            context: effectiveContext,
            autoescapeState,
            autoescapeEvidence,
            inheritanceChain: macroChain || nextChain,
            sourceFile: taint.sourceFile,
            sourceLine: taint.sourceLine,
          },
          analysisLimitations: analysisLimitations.length > 0 ? analysisLimitations : undefined,
        });
      }
    };

    inspectExpressions(tmpl.expressions, tmpl);

    // Follow static `{% extends %}` parent template
    if (tmpl.extendsTarget) {
      const parent = resolveTemplatePath(tmpl.extendsTarget, parsedByPath, tmpl.file);
      if (parent) {
        templateInheritanceResolved++;
        evalTemplate(parent, inv, contextVars, autoInfo, visited, nextChain, depth + 1);
      }
    } else if (tmpl.hasDynamicExtends) {
      unresolvedDynamicTemplates++;
    }

    // Follow `{% include %}` partials
    for (const inc of tmpl.includes) {
      if (inc.target) {
        const incTmpl = resolveTemplatePath(inc.target, parsedByPath, tmpl.file);
        if (incTmpl) {
          templateInheritanceResolved++;
          evalTemplate(incTmpl, inv, contextVars, autoInfo, visited, nextChain, depth + 1);
        }
      } else if (inc.dynamicExpr) {
        unresolvedDynamicTemplates++;
      }
    }
  };

  for (const inv of invocations) {
    if (!inv.templateName) {
      unresolvedDynamicTemplates++;
      // If template path itself is attacker-controlled, report dynamic template selection risk
      if (inv.templateNameTainted && !inv.templateNameTainted.sanitizers.has('strict_allowlist')) {
        const key = `dyn-tmpl:${inv.file}:${inv.line}`;
        if (!emittedKeys.has(key)) {
          emittedKeys.add(key);
          const pyMod = graph.modules.get(inv.file);
          const pyContent = pyMod ? pyMod.parsed.lines.join('\n') : '';
          detections.push({
            ruleId: 'PY-PATH-TRAVERSAL',
            vulnFamily: 'path-traversal',
            sinkKey: `dynamic-template-path@${inv.line}`,
            title: 'Dynamic Template Name Controlled by Untrusted Input',
            description: `Untrusted input from ${inv.templateNameTainted.sourceLabel} determines the template path passed to render at \`${inv.file}:${inv.line}\`, risking unauthorized template disclosure or path traversal.`,
            vulnerabilityCategory: 'Path Traversal',
            cweId: 'CWE-22',
            owaspCategory: 'A01:2021 - Broken Access Control',
            severity: 'High',
            confidence: 'Medium',
            verificationStatus: 'Strong Evidence',
            verificationRationale: `Dynamic template name from ${inv.templateNameTainted.sourceLabel} cannot be statically resolved to a fixed template file at ${inv.file}:${inv.line}.`,
            engine: 'Python Template Security Analyzer',
            file: inv.file,
            line: inv.line,
            evidence: buildCodeEvidence(
              { path: inv.file, content: pyContent, size: Buffer.byteLength(pyContent, 'utf8') },
              inv.line,
              'Python Template Security Analyzer',
            ),
            perspectives: getRulePerspectives('PY-PATH-TRAVERSAL'),
            userFriendlyExplanation:
              'User input selects which template file is rendered, which can expose unintended templates or traverse directories.',
            technicalExplanation:
              'Passing attacker-controlled template names to `render_template()` or Django `render()` breaks static template guarantees and may allow template inclusion outside the intended set.',
            attackScenario:
              'An attacker supplies a crafted template name or relative traversal path to render administrative or unintended templates.',
            potentialImpact: 'Information disclosure, authorization bypass, or unintended template execution.',
            recommendedRemediation:
              'Map user input through an explicit dictionary allowlist of approved template filenames before calling render.',
            remediationExample: {
              beforeLabel: 'Allowlisted template selection',
              afterCode: `ALLOWED_TEMPLATES = {"home": "home.html", "about": "about.html"}\ntmpl = ALLOWED_TEMPLATES.get(page, "home.html")\nreturn render_template(tmpl)`,
            },
            verificationMethod: 'Verify invalid template names are rejected or fall back to a default template.',
            references: [
              {
                standard: 'CWE',
                id: 'CWE-22',
                label: 'Improper Limitation of a Pathname to a Restricted Directory',
                url: 'https://cwe.mitre.org/data/definitions/22.html',
              },
            ],
            affectedComponents: [inv.file],
            taintPath: [
              ...inv.templateNameTainted.steps,
              {
                role: 'sink',
                label: 'Dynamic template path argument',
                file: inv.file,
                line: inv.line,
                snippet: inv.callSnippet,
              },
            ],
            language: 'python',
            framework: inv.framework,
            analysisLimitations: [
              'Dynamic template path could not be statically resolved; template-internal XSS sinks were not inspected for this render call.',
            ],
          });
        }
      }
      continue;
    }

    const resolvedTmpl = resolveTemplatePath(inv.templateName, parsedByPath, inv.file);
    if (!resolvedTmpl) {
      unresolvedDynamicTemplates++;
      continue;
    }

    const autoInfo = getEffectiveAutoescape(inv, resolvedTmpl.file, envConfig);
    evalTemplate(resolvedTmpl, inv, inv.contextVars, autoInfo, new Set(), [], 0);
  }

  // 4. `|safe` on an object attribute with no traceable Python value: typically a stored model field
  // (`{{ task.title|safe }}`) or a context-processor `user`. Flagged for review, not as confirmed.
  const cleaned = sanitisedFields(graph);
  for (const tmpl of parsedByPath.values()) {
    if (!isInTemplatesDir(tmpl.file) && !tmpl.lines.some((l) => l.includes('{%'))) continue;
    for (const expr of tmpl.expressions) {
      if (!isUntracedSafeAttribute(expr, cleaned, tmpl.loopBindings, tmpl.lines.join('\n')) || tracedExprs.has(`${tmpl.file}:${expr.line}:${expr.fullVarPath}`)) continue;
      const key = `${tmpl.file}:${expr.line}:raw_html:${expr.baseVar}`;
      if (emittedKeys.has(key)) continue;
      emittedKeys.add(key);
      const engine: TemplateEngineKind = invocations.some((i) => i.framework === 'Django') ? 'Django Templates' : 'Jinja2';
      const content = tmpl.lines.join('\n');
      const rem = buildContextSpecificRemediation('raw_html', engine, expr.attributeName);
      const evidence = `\`|safe\` disables auto-escaping at ${tmpl.file}:${expr.line}.`;
      detections.push({
        ruleId: 'PY-TEMPLATE-XSS',
        vulnFamily: 'xss',
        sinkKey: `template-xss:${tmpl.file}@${expr.line}:${expr.baseVar}`,
        title: `${engine} Unescaped Object Attribute via \`|safe\` Filter`,
        description: `\`{{ ${expr.rawExpr} }}\` in \`${tmpl.file}:${expr.line}\` renders an object attribute without HTML escaping. If users can write that attribute, this is stored XSS.`,
        vulnerabilityCategory: 'Cross-Site Scripting (XSS)',
        cweId: 'CWE-79',
        owaspCategory: 'A03:2021 - Injection',
        severity: 'Medium',
        confidence: 'Medium',
        verificationStatus: 'Needs Review',
        verificationRationale: `${evidence} The origin of the value was not traced.`,
        engine: 'Python Template Security Analyzer',
        file: tmpl.file,
        line: expr.line,
        evidence: buildCodeEvidence(
          { path: tmpl.file, content, size: Buffer.byteLength(content, 'utf8') },
          expr.line,
          'Python Template Security Analyzer',
          { note: evidence },
        ),
        perspectives: getRulePerspectives('PY-TEMPLATE-XSS'),
        userFriendlyExplanation: 'Text stored in the application is put into the page as raw HTML, so anyone who can edit it can run script in other visitors’ browsers.',
        technicalExplanation: evidence,
        attackScenario: 'An attacker saves markup containing a script handler in the field; it executes for everyone who views the page.',
        potentialImpact: 'Session hijacking and actions performed as the victim.',
        recommendedRemediation: rem.guidance,
        remediationExample: { beforeLabel: `${engine} — raw_html`, afterCode: rem.afterCode },
        verificationMethod: 'Store an HTML probe in the field and confirm the rendered page shows it as text.',
        references: [{ standard: 'CWE', id: 'CWE-79', label: 'Cross-Site Scripting', url: 'https://cwe.mitre.org/data/definitions/79.html' }],
        affectedComponents: [tmpl.file],
        language: 'python',
        analysisLimitations: ['The value was not traced to its origin; confirm whether users can write it.'],
      });
    }
  }

  const inheritanceAndTaintMs = Date.now() - tFlow;
  const totalTemplateMs = Date.now() - totalStart;

  return {
    detections,
    templatesDiscovered,
    templatesParsedSuccessfully,
    templatesParsedUnsuccessfully,
    templateInheritanceResolved,
    unresolvedDynamicTemplates,
    findingsSuppressedBySanitizer,
    parseFailures,
    budgetExhaustionReasons: Array.from(new Set(budgetExhaustionReasons)),
    timingsMs: {
      discoveryMs,
      parsingMs,
      inheritanceAndTaintMs,
      totalTemplateMs,
    },
  };
}
