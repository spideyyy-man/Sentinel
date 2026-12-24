import type { IngestedFile } from '../../shared/types';
import { buildCodeEvidence } from './evidenceHelper';
import type { RawDetection } from './layer1ConfigSecrets';
import { getRulePerspectives } from './threatMappingRegistry';

const ENGINE = 'Layer 2 — EJS Template Rules';
/** `<%- expr %>` is EJS output without HTML escaping (`<%=` escapes). */
const RAW_OUTPUT = /<%-([\s\S]*?)[-_]?%>/g;
/** Names supplied by EJS itself or layout helpers, holding already-rendered markup. */
const FRAMEWORK_ROOTS = new Set(['body', 'style', 'styles', 'script', 'scripts', 'blocks', 'true', 'false', 'null', 'undefined', 'this']);

/**
 * True when one operand of the output expression is a variable or property (or markdown rendering
 * of one). Other calls (`include`, `JSON.stringify`, sanitizers, helpers) are not judged.
 */
function emitsVariable(expression: string): boolean {
  let expr = expression
    .replace(/'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"/g, "''")
    .replace(/`(?:\\.|[^`\\])*`/g, (t) => (t.match(/\$\{[^}]*\}/g) ?? ["''"]).map((p) => p.replace(/^\$\{|\}$/g, '')).join('+'))
    .replace(/\?\./g, '.')
    .replace(/\?\?/g, '||')
    .replace(/;\s*$/, '');
  // A ternary's condition is never written to the page.
  if (expr.includes('?')) expr = expr.slice(expr.indexOf('?') + 1);
  return expr.split(/\+|\|\||&&|:/).some((raw) => {
    let operand = raw.trim().replace(/^\(+/, '').replace(/^(?:new\s+)?String\(\s*/, '');
    const markdown = /^(?:marked(?:\.parse)?|markdown(?:\.render|\.toHTML)?|md\.render)\s*\(\s*([\s\S]*?)\)*$/.exec(operand);
    if (markdown) operand = markdown[1].trim().replace(/^(?:new\s+)?String\(\s*/, '');
    // `user.bio.replace(...)` still emits `user.bio`.
    operand = operand.replace(/(?:\.(?:replace|toString|trim|join|slice|substring|toUpperCase|toLowerCase)\s*\([\s\S]*)$/, '').replace(/\)+$/, '');
    if (!/^[A-Za-z_$][\w$]*(?:\.[\w$]+|\[[^\][]*\])*$/.test(operand)) return false;
    const parts = operand.split(/[.[]/);
    const root = parts[0] === 'locals' && parts.length > 1 ? parts[1].replace(/['\]]/g, '') : parts[0];
    return !FRAMEWORK_ROOTS.has(root) && !/^(?:id|_id|length)$/.test(parts[parts.length - 1]);
  });
}

export function findEjsUnescapedOutput(file: IngestedFile): RawDetection[] {
  const detections: RawDetection[] = [];
  for (const match of file.content.matchAll(RAW_OUTPUT)) {
    const expression = match[1].trim();
    if (!emitsVariable(expression)) continue;
    const line = file.content.slice(0, match.index).split('\n').length;
    const fromRequest = /\breq\.|\b(?:query|params)\./.test(expression);
    const note = `\`<%- ${expression.slice(0, 80)} %>\` writes the value into the page without HTML escaping.`;
    detections.push({
      ruleId: 'FE-EJS-UNESCAPED',
      vulnFamily: 'xss',
      sinkKey: `ejs-unescaped:${line}:${match.index}`,
      title: 'Unescaped EJS Output (`<%- %>`)',
      description: note,
      vulnerabilityCategory: 'Cross-Site Scripting (XSS)',
      cweId: 'CWE-79',
      owaspCategory: 'A03:2021 Injection',
      severity: fromRequest ? 'High' : 'Medium',
      confidence: 'Medium',
      verificationStatus: fromRequest ? 'Strong Evidence' : 'Needs Review',
      verificationRationale: fromRequest
        ? 'Request data is written with the unescaped output tag.'
        : 'Unescaped output of a variable; the origin of the value was not traced.',
      engine: ENGINE,
      file: file.path,
      line,
      evidence: buildCodeEvidence(file, line, ENGINE, { note }),
      perspectives: getRulePerspectives('FE-EJS-UNESCAPED'),
      userFriendlyExplanation:
        'This page inserts a value as raw HTML. If a user can influence it, they can run script in other visitors’ browsers.',
      technicalExplanation: '`<%-` skips the HTML escaping that `<%=` applies.',
      attackScenario: 'An attacker supplies markup with a script handler that ends up in this value.',
      potentialImpact: 'Session hijacking and actions performed as the victim.',
      recommendedRemediation: 'Use `<%= %>`. If markup is required, sanitize it with an allowlist sanitizer first.',
      remediationExample: { beforeLabel: 'Escaped EJS output', afterCode: '<%= value %>' },
      verificationMethod: 'Render the view with an HTML probe in the value and confirm it appears as text.',
      references: [{ standard: 'CWE', id: 'CWE-79', label: 'Cross-Site Scripting' }],
      affectedComponents: [file.path],
    });
  }
  return detections;
}
