/**
 * Phase 11 — Evidence-Backed Remediation Intelligence System (Part 5).
 *
 * Produces deterministic, context-specific remediation plans and safe unified-diff
 * patch proposals tied directly to each finding's file, line, ruleId, framework,
 * taint path, and contextual configuration metadata.
 *
 * Never mutates files on disk and never fabricates unsafe patches when structural
 * refactoring is required (`canAutoPatch: false` with explicit `uncertaintyReason`).
 */

import { performance } from 'node:perf_hooks';
import type {
  Finding,
  IngestedFile,
  RemediationPatchProposal,
  RemediationPlan,
} from '../../shared/types';

function normalizePath(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\.\//, '');
}

/**
 * Generates a clean unified diff (git-style `--- a/...`, `+++ b/...`, `@@ ... @@`)
 * between two text buffers with 3 lines of surrounding context.
 */
export function buildUnifiedDiff(
  filePath: string,
  originalText: string,
  proposedText: string,
): string {
  const origLines = originalText.split(/\r?\n/);
  const propLines = proposedText.split(/\r?\n/);

  // Find first and last differing line indices
  let start = 0;
  while (start < origLines.length && start < propLines.length && origLines[start] === propLines[start]) {
    start++;
  }
  if (start === origLines.length && start === propLines.length) {
    return '';
  }

  let origEnd = origLines.length - 1;
  let propEnd = propLines.length - 1;
  while (origEnd >= start && propEnd >= start && origLines[origEnd] === propLines[propEnd]) {
    origEnd--;
    propEnd--;
  }

  const ctxStart = Math.max(0, start - 3);
  const origCtxEnd = Math.min(origLines.length - 1, origEnd + 3);
  const propCtxEnd = Math.min(propLines.length - 1, propEnd + 3);

  const origCount = origCtxEnd - ctxStart + 1;
  const propCount = propCtxEnd - ctxStart + 1;

  const out: string[] = [
    `--- a/${filePath}`,
    `+++ b/${filePath}`,
    `@@ -${ctxStart + 1},${origCount} +${ctxStart + 1},${propCount} @@`,
  ];

  for (let i = ctxStart; i < start; i++) {
    out.push(` ${origLines[i]}`);
  }
  for (let i = start; i <= origEnd; i++) {
    out.push(`-${origLines[i]}`);
  }
  for (let i = start; i <= propEnd; i++) {
    out.push(`+${propLines[i]}`);
  }
  for (let i = origEnd + 1; i <= origCtxEnd; i++) {
    out.push(` ${origLines[i]}`);
  }

  return out.join('\n');
}

function inferFramework(finding: Finding, fileContent: string): string {
  const hay = `${finding.title} ${finding.description} ${finding.affectedComponents.join(' ')} ${finding.primaryFile}`.toLowerCase();
  if (hay.includes('django') || /django\.|INSTALLED_APPS|MIDDLEWARE\s*=/.test(fileContent)) return 'Django';
  if (hay.includes('fastapi') || /FastAPI\(|starlette/.test(fileContent)) return 'FastAPI / Starlette';
  if (hay.includes('flask') || /from flask|Flask\(/.test(fileContent)) return 'Flask';
  if (hay.includes('jinja')) return 'Jinja2';
  if (hay.includes('express') || /express\(|app\.use\(/.test(fileContent)) return 'Express / Node.js';
  if (finding.primaryFile.toLowerCase().endsWith('.py')) return 'Python';
  if (/\.(?:html|jinja|jinja2|j2)$/i.test(finding.primaryFile)) return 'HTML Template (Django / Jinja2)';
  return 'JavaScript / TypeScript';
}

function ensurePythonImportOs(lines: string[]): string[] {
  if (lines.some((l) => /^\s*import\s+os\b|^\s*from\s+os\s+import\b/.test(l))) {
    return lines;
  }
  // Insert after leading comments/docstrings/future imports
  let insertAt = 0;
  for (let i = 0; i < Math.min(lines.length, 15); i++) {
    const t = lines[i].trim();
    if (t.startsWith('#') || t.startsWith('from __future__') || t === '') {
      insertAt = i + 1;
    } else {
      break;
    }
  }
  const copy = [...lines];
  copy.splice(insertAt, 0, 'import os');
  return copy;
}

interface PatchAttempt {
  proposedContent: string;
  changeExplanations: string[];
  environmentTargetNote?: string;
}

function attemptDeterministicPatch(
  finding: Finding,
  file: IngestedFile,
): PatchAttempt | null {
  const content = file.content;
  const lines = content.split(/\r?\n/);
  const lineIdx = Math.max(0, Math.min(lines.length - 1, finding.primaryLine - 1));
  const targetLine = lines[lineIdx] || '';
  const rule = (finding.ruleId || '').toUpperCase();
  const titleLower = finding.title.toLowerCase();
  const catLower = finding.vulnerabilityCategory.toLowerCase();

  // Helper to replace a specific line safely
  const replaceLineAt = (
    idx: number,
    newLine: string,
    explanations: string[],
    envNote?: string,
    needPyOs = false,
  ): PatchAttempt | null => {
    if (idx < 0 || idx >= lines.length || newLine === lines[idx]) return null;
    const updated = [...lines];
    updated[idx] = newLine;
    const finalLines = needPyOs ? ensurePythonImportOs(updated) : updated;
    return {
      proposedContent: finalLines.join('\n'),
      changeExplanations: explanations,
      environmentTargetNote: envNote,
    };
  };

  // Helper to replace the finding's primary line safely
  const replaceLine = (newLine: string, explanations: string[], envNote?: string, needPyOs = false): PatchAttempt | null =>
    replaceLineAt(lineIdx, newLine, explanations, envNote, needPyOs);

  // 1. Python DEBUG = True
  if (/^\s*DEBUG\s*=\s*True\b/.test(targetLine)) {
    const indent = targetLine.match(/^(\s*)/)?.[1] || '';
    return replaceLine(
      `${indent}DEBUG = os.environ.get("DEBUG", "false").lower() == "true"`,
      ['Replaced hardcoded `DEBUG = True` with an environment-driven boolean defaulting to `False`.'],
      'Ensures production deployments run with debug mode disabled unless explicitly opted in locally.',
      true,
    );
  }

  // 2. Flask `app.run(..., debug=True)` or FastAPI/Starlette `FastAPI(..., debug=True)`
  if (/\bdebug\s*=\s*True\b/.test(targetLine)) {
    return replaceLine(
      targetLine.replace(/\bdebug\s*=\s*True\b/, 'debug=False'),
      ['Disabled `debug=True` to prevent exposing interactive tracebacks or the Werkzeug debugger.'],
      'Apply in production entrypoints; enable debug only via local CLI flags.',
    );
  }

  // 3. Django ALLOWED_HOSTS = ['*'] or TrustedHostMiddleware(allowed_hosts=['*'])
  if (/\bALLOWED_HOSTS\s*=\s*\[[^\]]*['"]\*['"]/.test(targetLine)) {
    const indent = targetLine.match(/^(\s*)/)?.[1] || '';
    return replaceLine(
      `${indent}ALLOWED_HOSTS = [h.strip() for h in os.environ.get("ALLOWED_HOSTS", "localhost").split(",") if h.strip()]`,
      ['Replaced wildcard `ALLOWED_HOSTS = ["*"]` with an explicit host list parsed from the `ALLOWED_HOSTS` environment variable.'],
      'Set `ALLOWED_HOSTS=app.example.com` in production deployment configuration.',
      true,
    );
  }
  if (/TrustedHostMiddleware/.test(targetLine) && /allowed_hosts\s*=\s*\[[^\]]*['"]\*['"]/.test(targetLine)) {
    return replaceLine(
      targetLine.replace(/allowed_hosts\s*=\s*\[[^\]]*\]/, 'allowed_hosts=["app.example.com"]'),
      ['Replaced wildcard `"*"` in `TrustedHostMiddleware` with an explicit trusted hostname allowlist.'],
      'Replace `"app.example.com"` with your exact production domain(s).',
    );
  }

  // 4. Python hardcoded SECRET_KEY or env fallback
  if (/^\s*(?:[A-Za-z_][A-Za-z0-9_.]*\.config\[['"]SECRET_KEY['"]\]|[A-Za-z_][A-Za-z0-9_]*\.secret_key|SECRET_KEY)\s*=/.test(targetLine)) {
    const lhs = targetLine.split('=')[0].trimEnd();
    return replaceLine(
      `${lhs} = os.environ["SECRET_KEY"]`,
      ['Replaced hardcoded or fallback `SECRET_KEY` with fail-closed `os.environ["SECRET_KEY"]` lookup.'],
      'Provide a cryptographically random 32+ byte `SECRET_KEY` in deployment secrets and rotate the exposed key.',
      true,
    );
  }

  // 5. Python SessionMiddleware secret_key / https_only=False
  if (/SessionMiddleware/.test(targetLine)) {
    let next = targetLine;
    const notes: string[] = [];
    if (/secret_key\s*=\s*['"][^'"]+['"]/.test(next)) {
      next = next.replace(/secret_key\s*=\s*['"][^'"]+['"]/, 'secret_key=os.environ["SESSION_SECRET"]');
      notes.push('Loaded `SessionMiddleware.secret_key` from `os.environ["SESSION_SECRET"]` instead of a hardcoded literal.');
    }
    if (/\bhttps_only\s*=\s*False\b/.test(next)) {
      next = next.replace(/\bhttps_only\s*=\s*False\b/, 'https_only=True');
      notes.push('Enabled `https_only=True` so session cookies carry the `Secure` attribute.');
    }
    if (notes.length > 0) {
      return replaceLine(next, notes, 'Ensure `SESSION_SECRET` is configured in production.', next.includes('os.environ'));
    }
  }

  // 6. Python Django/Flask cookie & security flags (`= False` -> `= True`)
  const pyFlagMatch = targetLine.match(
    /^(\s*(?:[A-Za-z_][A-Za-z0-9_.]*\.config\[['"])?(SESSION_COOKIE_SECURE|SESSION_COOKIE_HTTPONLY|CSRF_COOKIE_SECURE|WTF_CSRF_ENABLED|SECURE_CONTENT_TYPE_NOSNIFF|SECURE_SSL_REDIRECT)(?:['"]\])?\s*=\s*)False\b/,
  );
  if (pyFlagMatch) {
    return replaceLine(
      `${pyFlagMatch[1]}True`,
      [`Hardened \`${pyFlagMatch[2]}\` from \`False\` to \`True\`.`],
      'Verify HTTPS is terminated cleanly in staging/production before enabling `SECURE_SSL_REDIRECT` or `SESSION_COOKIE_SECURE`.',
    );
  }

  // 7. Python `SESSION_COOKIE_SAMESITE = 'None'` -> `'Lax'`
  if (/SESSION_COOKIE_SAMESITE\s*=\s*['"]none['"]/i.test(targetLine)) {
    return replaceLine(
      targetLine.replace(/['"]none['"]/i, '"Lax"'),
      ['Changed `SESSION_COOKIE_SAMESITE` from `"None"` to `"Lax"` to restrict cross-site cookie transmission.'],
    );
  }

  // 8. Python `X_FRAME_OPTIONS = 'ALLOWALL'` -> `'DENY'`
  if (/X_FRAME_OPTIONS\s*=\s*['"]allowall['"]/i.test(targetLine)) {
    return replaceLine(
      targetLine.replace(/['"]allowall['"]/i, '"DENY"'),
      ['Hardened `X_FRAME_OPTIONS` from `"ALLOWALL"` to `"DENY"` to prevent clickjacking.'],
    );
  }

  // 9. Python `CSRF_TRUSTED_ORIGINS` wildcard
  if (/CSRF_TRUSTED_ORIGINS\s*=\s*\[[^\]]*\*/.test(targetLine)) {
    const indent = targetLine.match(/^(\s*)/)?.[1] || '';
    return replaceLine(
      `${indent}CSRF_TRUSTED_ORIGINS = ["https://app.example.com"]`,
      ['Replaced wildcard origin in `CSRF_TRUSTED_ORIGINS` with an explicit trusted HTTPS origin.'],
      'Update `"https://app.example.com"` to your real frontend origin.',
    );
  }

  // 10. Python Django / Flask / FastAPI CORS wildcard + credentials
  if (/CORS_ALLOW_ALL_ORIGINS\s*=\s*True|CORS_ORIGIN_ALLOW_ALL\s*=\s*True/.test(targetLine)) {
    const indent = targetLine.match(/^(\s*)/)?.[1] || '';
    return replaceLine(
      `${indent}CORS_ALLOW_ALL_ORIGINS = False\n${indent}CORS_ALLOWED_ORIGINS = ["https://app.example.com"]`,
      ['Disabled `CORS_ALLOW_ALL_ORIGINS` and configured an explicit `CORS_ALLOWED_ORIGINS` allowlist.'],
      'Replace `"https://app.example.com"` with your exact frontend origin(s).',
    );
  }
  if (/\bCORS\s*\(/.test(targetLine) && /origins\s*=\s*(?:['"]\*['"]|\[[^\]]*['"]\*['"]\])/.test(targetLine)) {
    return replaceLine(
      targetLine.replace(/origins\s*=\s*(?:['"]\*['"]|\[[^\]]*['"]\*['"]\])/, 'origins=["https://app.example.com"]'),
      ['Restricted Flask-CORS `origins` from `"*"` to an explicit trusted origin list while keeping `supports_credentials=True`.'],
      'Update `"https://app.example.com"` to your frontend origin.',
    );
  }
  if (/allow_origins\s*=\s*\[[^\]]*['"]\*['"]/.test(targetLine)) {
    return replaceLine(
      targetLine.replace(/allow_origins\s*=\s*\[[^\]]*\]/, 'allow_origins=["https://app.example.com"]'),
      ['Replaced wildcard `allow_origins=["*"]` with an explicit origin allowlist in FastAPI `CORSMiddleware`.'],
    );
  }
  if (/allow_origin_regex\s*=\s*r?['"]\.\*['"]/.test(targetLine)) {
    return replaceLine(
      targetLine.replace(/allow_origin_regex\s*=\s*r?['"]\.\*['"]/, 'allow_origins=["https://app.example.com"]'),
      ['Replaced permissive `allow_origin_regex=".*"` with an explicit `allow_origins` allowlist.'],
    );
  }

  // 11. Python `set_cookie(..., httponly=False / secure=False)`
  if (/\.set_cookie\s*\(/.test(targetLine) && (/\bhttponly\s*=\s*False\b/i.test(targetLine) || /\bsecure\s*=\s*False\b/i.test(targetLine))) {
    const next = targetLine
      .replace(/\bhttponly\s*=\s*False\b/gi, 'httponly=True')
      .replace(/\bsecure\s*=\s*False\b/gi, 'secure=True')
      .replace(/samesite\s*=\s*['"]none['"]/gi, 'samesite="Lax"');
    return replaceLine(next, ['Hardened `set_cookie()` attributes (`httponly=True`, `secure=True`, `samesite="Lax"`).']);
  }

  // 12. Template XSS: `{{ expr|safe }}` -> `{{ expr }}`
  if (/\|\s*safe\b/.test(targetLine) && /\{\{[^}]+\|\s*safe\b[^}]*\}\}/.test(targetLine)) {
    return replaceLine(
      targetLine.replace(/\|\s*safe\b/g, ''),
      ['Removed `|safe` autoescape bypass filter so the template engine HTML-escapes untrusted output automatically.'],
    );
  }

  // 13. Template inline event-handler XSS (`onclick="fn('{{ item }}')"`) -> `|escapejs`
  if (
    (titleLower.includes('event handler') || /\bon[a-z]+\s*=\s*["'][^"']*\{\{/.test(targetLine)) &&
    /\{\{\s*([A-Za-z_][A-Za-z0-9_.]*)\s*\}\}/.test(targetLine)
  ) {
    return replaceLine(
      targetLine.replace(/\{\{\s*([A-Za-z_][A-Za-z0-9_.]*)\s*\}\}/g, '{{ $1|escapejs }}'),
      [
        'Applied `|escapejs` inside the quoted JavaScript string literal in the event-handler attribute to prevent JS string breakout.',
        'For best long-term hygiene, prefer moving dynamic values to `data-*` attributes and attaching listeners in an external script.',
      ],
    );
  }

  // 14. Python unsafe `yaml.load(...)` -> `yaml.safe_load(...)`
  if (/\byaml\.load\s*\(/.test(targetLine)) {
    const next = targetLine.replace(/\byaml\.load\s*\(\s*([^,)]+)(?:,\s*Loader\s*=\s*[^)]+)?\)/, 'yaml.safe_load($1)');
    return replaceLine(next, ['Replaced unsafe `yaml.load()` with `yaml.safe_load()` to block arbitrary Python object deserialization.']);
  }

  // 15. Python XXE `resolve_entities=True` -> `resolve_entities=False, no_network=True` (checks primary line or nearby XMLParser setup)
  {
    const searchStart = Math.max(0, lineIdx - 10);
    const searchEnd = Math.min(lines.length - 1, lineIdx + 5);
    let xxeIdx = /\bresolve_entities\s*=\s*True\b/.test(targetLine) ? lineIdx : -1;
    if (xxeIdx === -1 && (catLower.includes('xxe') || catLower.includes('xml') || rule.includes('XXE'))) {
      for (let i = lineIdx; i >= searchStart; i--) {
        if (/\bresolve_entities\s*=\s*True\b/.test(lines[i])) {
          xxeIdx = i;
          break;
        }
      }
      if (xxeIdx === -1) {
        for (let i = lineIdx + 1; i <= searchEnd; i++) {
          if (/\bresolve_entities\s*=\s*True\b/.test(lines[i])) {
            xxeIdx = i;
            break;
          }
        }
      }
    }
    if (xxeIdx !== -1) {
      let next = lines[xxeIdx];
      if (/\bno_network\s*=\s*False\b/.test(next)) {
        next = next
          .replace(/\bresolve_entities\s*=\s*True\b/, 'resolve_entities=False')
          .replace(/\bno_network\s*=\s*False\b/, 'no_network=True');
      } else if (/\bno_network\s*=/.test(next)) {
        next = next.replace(/\bresolve_entities\s*=\s*True\b/, 'resolve_entities=False');
      } else {
        next = next.replace(/\bresolve_entities\s*=\s*True\b/, 'resolve_entities=False, no_network=True');
      }
      return replaceLineAt(
        xxeIdx,
        next,
        ['Disabled external XML entity resolution (`resolve_entities=False, no_network=True`) to prevent XXE.'],
      );
    }
  }

  // 16. JS/TS weak env secret fallback: `process.env.X || 'literal'`
  const jsFallbackMatch = targetLine.match(
    /(process\.env\.[A-Z0-9_]+)\s*(?:\|\||\?\?)\s*(['"][^'"]+['"])/i,
  );
  if (jsFallbackMatch && (rule === 'CFG-CTX-SECRET' || catLower.includes('secret'))) {
    const envExpr = jsFallbackMatch[1];
    return replaceLine(
      targetLine.replace(jsFallbackMatch[0], `${envExpr}!`),
      [`Removed hardcoded fallback literal for \`${envExpr}\` so the application never silently signs tokens with a known default.`],
      `Ensure \`${envExpr.replace('process.env.', '')}\` is injected in runtime environment variables.`,
    );
  }

  // 17. JS/TS `app.set('trust proxy', true)` -> `app.set('trust proxy', 1)`
  if (/\.set\s*\(\s*['"]trust proxy['"]\s*,\s*true\s*\)/.test(targetLine)) {
    return replaceLine(
      targetLine.replace(/,\s*true\s*\)/, ', 1)'),
      ["Bounded Express `'trust proxy'` to `1` trusted reverse-proxy hop instead of unbounded `true`."],
      'Match the numeric hop count to your exact reverse-proxy / load-balancer architecture.',
    );
  }

  // 18. JS/TS Express CORS `origin: '*'` or `origin: true` with credentials (single- or multi-line)
  if (/\bcors\s*\(/.test(targetLine) || catLower.includes('cors') || rule.includes('CORS')) {
    const start = Math.max(0, lineIdx - 1);
    const end = Math.min(lines.length - 1, lineIdx + 6);
    for (let i = start; i <= end; i++) {
      if (/\borigin\s*:\s*(?:['"]\*['"]|true\b)/.test(lines[i])) {
        return replaceLineAt(
          i,
          lines[i].replace(/\borigin\s*:\s*(?:['"]\*['"]|true\b)/, "origin: ['https://app.example.com']"),
          ['Replaced permissive wildcard/reflected CORS `origin` with an explicit trusted origin allowlist.'],
          'Replace `https://app.example.com` with your production frontend origin.',
        );
      }
    }
  }

  // 19. JS/TS insecure cookie flags (`httpOnly: false`, `secure: false`, `sameSite: 'none'`) — supports single- or multi-line cookie objects
  if (catLower.includes('cookie') || rule === 'CFG-CTX-COOKIE' || rule === 'BE-INSECURE-COOKIE') {
    const start = Math.max(0, lineIdx - 1);
    const end = Math.min(lines.length - 1, lineIdx + 8);
    const updated = [...lines];
    let changed = false;
    for (let i = start; i <= end; i++) {
      const orig = updated[i];
      if (
        /\bhttpOnly\s*:\s*false\b/.test(orig) ||
        /\bsecure\s*:\s*false\b/.test(orig) ||
        /\bsameSite\s*:\s*['"]none['"]/i.test(orig)
      ) {
        const next = orig
          .replace(/\bhttpOnly\s*:\s*false\b/g, 'httpOnly: true')
          .replace(/\bsecure\s*:\s*false\b/g, 'secure: true')
          .replace(/\bsameSite\s*:\s*['"]none['"]/gi, "sameSite: 'lax'");
        if (next !== orig) {
          updated[i] = next;
          changed = true;
        }
      }
    }
    if (changed) {
      return {
        proposedContent: updated.join('\n'),
        changeExplanations: ['Hardened cookie security flags (`httpOnly: true`, `secure: true`, `sameSite: "lax"`).'],
      };
    }
  }

  // 20. JS/TS Helmet disabled directives (`contentSecurityPolicy: false` -> remove/true)
  if (/\bhelmet\s*\(/.test(targetLine) && /\b(?:contentSecurityPolicy|frameguard|hsts|noSniff)\s*:\s*false\b/.test(targetLine)) {
    const next = targetLine.replace(/\b(contentSecurityPolicy|frameguard|hsts|noSniff)\s*:\s*false\b/g, '$1: true');
    return replaceLine(next, ['Re-enabled disabled Helmet browser security header protection(s).']);
  }

  // 21. JS/TS `rejectUnauthorized: false` -> `rejectUnauthorized: true`
  if (/\brejectUnauthorized\s*:\s*false\b/.test(targetLine)) {
    return replaceLine(
      targetLine.replace(/\brejectUnauthorized\s*:\s*false\b/, 'rejectUnauthorized: true'),
      ['Re-enabled TLS certificate verification (`rejectUnauthorized: true`) to prevent MITM attacks.'],
    );
  }

  // 22. Python verify=False -> verify=True
  if (rule === 'PY-TLS-DISABLED' && /\bverify\s*=\s*False\b/.test(targetLine)) {
    return replaceLine(
      targetLine.replace(/\bverify\s*=\s*False\b/, 'verify=True'),
      ['Re-enabled TLS certificate verification (verify=True).'],
    );
  }

  return null;
}

/**
 * Generates an evidence-backed, context-specific RemediationPlan for a Finding.
 */
export function generateRemediationPlan(
  finding: Finding,
  files: IngestedFile[],
): RemediationPlan {
  const tStart = performance.now();
  const normTarget = normalizePath(finding.primaryFile);
  const fileObj = files.find((f) => normalizePath(f.path) === normTarget);
  const fileContent = fileObj?.content || '';
  const framework = inferFramework(finding, fileContent);

  const codePattern = (finding.evidence[0]?.snippet || '').trim() || `Line ${finding.primaryLine} in ${finding.primaryFile}`;
  const sourceStep = finding.taintPath?.find((s) => s.role === 'source');
  const sinkStep = finding.taintPath?.find((s) => s.role === 'sink');

  const sourceAndSink =
    sourceStep && sinkStep
      ? `Source: ${sourceStep.label} (${sourceStep.file}:${sourceStep.line}) -> Sink: ${sinkStep.label} (${sinkStep.file}:${sinkStep.line})`
      : finding.configContext
        ? `Configuration Context (${finding.configContext.environment}): ${finding.configContext.configRelationshipChain.join(' -> ')}`
        : `${finding.vulnerabilityCategory} at ${finding.primaryFile}:${finding.primaryLine}`;

  const whatToChange: string[] = [];
  if (finding.recommendedRemediation) {
    whatToChange.push(finding.recommendedRemediation);
  }
  if (finding.configContext?.importedConfigSources?.length) {
    whatToChange.push(
      `Check inherited configuration sources (${finding.configContext.importedConfigSources.join(', ')}) to ensure production settings explicitly override unsafe defaults.`,
    );
  }
  if (finding.configContext?.environment === 'unknown') {
    whatToChange.push(
      'Separate development and production settings cleanly (e.g. `settings/base.py` -> `settings/prod.py`) so production defaults always fail closed.',
    );
  }

  const verificationCriteria: string[] = [
    `Rescanning "${finding.primaryFile}" confirms the finding at line ${finding.primaryLine} (${finding.vulnerabilityCategory}) is resolved.`,
    `The modified file parses cleanly with zero syntax errors and full static analysis coverage maintained.`,
    `No new security findings are introduced in "${finding.primaryFile}" after applying the change.`,
  ];
  if (finding.verificationMethod) {
    verificationCriteria.push(finding.verificationMethod);
  }

  const remainingLimitations: string[] = [
    'Static rescanning verifies code-level and configuration-level fixes, but does not execute runtime integration tests or inspect external CDN/load-balancer rules.',
  ];
  if (finding.configContext?.unresolvedValues?.length) {
    remainingLimitations.push(
      `Dynamic configuration loaders remain outside static verification: ${finding.configContext.unresolvedValues.join('; ')}.`,
    );
  }

  let patchProposal: RemediationPatchProposal | undefined;
  if (fileObj) {
    const attempt = attemptDeterministicPatch(finding, fileObj);
    if (attempt && attempt.proposedContent !== fileObj.content) {
      const unifiedDiff = buildUnifiedDiff(finding.primaryFile, fileObj.content, attempt.proposedContent);
      patchProposal = {
        file: finding.primaryFile,
        originalCode: fileObj.content,
        proposedCode: attempt.proposedContent,
        unifiedDiff,
        changeExplanations: attempt.changeExplanations,
        environmentTargetNote: attempt.environmentTargetNote,
        canAutoPatch: true,
      };
    } else {
      patchProposal = {
        file: finding.primaryFile,
        originalCode: fileObj.content,
        proposedCode: fileObj.content,
        unifiedDiff: '',
        changeExplanations: [],
        canAutoPatch: false,
        uncertaintyReason:
          'This finding requires context-specific structural refactoring (such as query parameterization, authorization middleware wiring, or multi-file data-flow redesign) that cannot be safely synthesized by an automated single-line patch without developer review.',
      };
    }
  }

  const generationDurationMs = Math.max(0.1, Math.round((performance.now() - tStart) * 100) / 100);

  return {
    findingId: finding.id,
    ruleId: finding.ruleId || finding.vulnerabilityCategory,
    framework,
    file: finding.primaryFile,
    line: finding.primaryLine,
    codePattern,
    whatIsWrong: finding.description || finding.userFriendlyExplanation,
    whyItMatters: `${finding.potentialImpact} (${finding.cweId || 'CWE-N/A'}, ${finding.owaspCategory || 'OWASP'}).`,
    sourceAndSink,
    howItCanArise: finding.attackScenario || finding.technicalExplanation,
    whatToChange,
    whyFixAddressesIssue:
      patchProposal?.canAutoPatch && patchProposal.changeExplanations.length > 0
        ? `${patchProposal.changeExplanations.join(' ')} This removes the vulnerable pattern at ${finding.primaryFile}:${finding.primaryLine} while preserving application behavior.`
        : `Applying the recommended ${framework} security pattern closes the root cause (${finding.cweId || finding.vulnerabilityCategory}) rather than merely hiding the symptom.`,
    codeExample: finding.remediationExample || {
      beforeLabel: `Recommended ${framework} remediation`,
      afterCode: finding.recommendedRemediation,
    },
    verificationCriteria,
    remainingLimitations,
    patchProposal,
    generatedAt: new Date().toISOString(),
    generationDurationMs,
  };
}
