import type { SyntheticFixtureCase } from '../types';

/**
 * Phase 7 Permanent Development Regression Fixtures (`synthetic-v3` additions).
 *
 * Includes:
 * 1. Converted regression pairs from the two exposed `heldout-v1` failures (HO-05 & HO-06),
 *    kept separate from frozen `heldout-v1` and frozen `synthetic-v2`.
 * 2. Positive & negative pairs for every Phase 7 static-analysis & data-flow improvement:
 *    - Control-flow branch join (if/else, switch, try/catch)
 *    - Cross-file HTML sanitizer proof propagation into DOM sinks
 *    - Promise `.then()` & `decodeURIComponent()` taint propagation
 *    - `postMessage` missing vs strict `event.origin` validation
 *    - `window.localStorage` token storage vs benign UI preferences
 *    - JWT `algorithms: ['none']` vs strict allowlist
 *    - `cors({ origin: true, credentials: true })` vs explicit allowlist
 * 3. Additional negative controls for rule families flagged with <2 negatives in Phase 6 rule-quality audit.
 */
export const PHASE7_REGRESSION_FIXTURES: SyntheticFixtureCase[] = [
  // ── 1. Converted HO-05 Regression Pair (Cross-File DOMPurify Sanitizer Proof) ──
  {
    id: 'P7-HO05-DOMXSS-CLEAN',
    title: 'Cross-File DOMPurify Sanitizer Proof into dangerouslySetInnerHTML (Clean)',
    category: 'XSS & Client Security',
    subcategory: 'DOM XSS',
    description:
      'Converted from exposed heldout-v1 HO-05-DOMXSS-CLEAN: helper in another module sanitizes URL parameter with DOMPurify.sanitize() before React dangerouslySetInnerHTML.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'P7-HO05-DOMXSS-VULN',
    complexity: 'cross_file',
    scanMode: 'frontend',
    expectedFile: 'src/client/NoticeModal.tsx',
    expectedRuleIds: ['FE-XSS-DANGEROUS-HTML', 'TAINT-DOM-XSS'],
    expectedVulnFamilies: ['dom-xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: 'No DOM XSS finding when value is proven HTML-sanitized across modules via DOMPurify.sanitize()',
    files: [
      {
        path: 'src/client/utils/noticeParam.ts',
        content: `import DOMPurify from 'dompurify';

export function readSanitizedNotice(): string {
  const qs = new URLSearchParams(window.location.search);
  const raw = qs.get('notice') || '';
  return DOMPurify.sanitize(raw);
}
`,
      },
      {
        path: 'src/client/NoticeModal.tsx',
        content: `import React from 'react';
import { readSanitizedNotice } from './utils/noticeParam';

export function NoticeModal() {
  const safeMarkup = readSanitizedNotice();
  return <section dangerouslySetInnerHTML={{ __html: safeMarkup }} />;
}
`,
      },
    ],
  },
  {
    id: 'P7-HO05-DOMXSS-VULN',
    title: 'Cross-File Unsanitized URL Param into dangerouslySetInnerHTML (Vulnerable)',
    category: 'XSS & Client Security',
    subcategory: 'DOM XSS',
    description:
      'Positive counterpart to P7-HO05-DOMXSS-CLEAN: cross-file helper returns unsanitized URL param into dangerouslySetInnerHTML.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'P7-HO05-DOMXSS-CLEAN',
    complexity: 'cross_file',
    scanMode: 'frontend',
    expectedFile: 'src/client/NoticeModal.tsx',
    expectedRuleIds: ['TAINT-DOM-XSS', 'FE-XSS-DANGEROUS-HTML'],
    expectedVulnFamilies: ['dom-xss'],
    expectedCwe: 'CWE-79',
    expectedSeverity: 'High',
    expectedEvidence: 'dangerouslySetInnerHTML={{ __html: rawMarkup }}',
    files: [
      {
        path: 'src/client/utils/noticeParam.ts',
        content: `export function readRawNotice(): string {
  const qs = new URLSearchParams(window.location.search);
  return qs.get('notice') || '';
}
`,
      },
      {
        path: 'src/client/NoticeModal.tsx',
        content: `import React from 'react';
import { readRawNotice } from './utils/noticeParam';

export function NoticeModal() {
  const rawMarkup = readRawNotice();
  return <section dangerouslySetInnerHTML={{ __html: rawMarkup }} />;
}
`,
      },
    ],
  },

  // ── 2. Converted HO-06 Regression Pair (Conditional-Branch Reassignment Open Redirect) ──
  {
    id: 'P7-HO06-REDIRECT-VULN',
    title: 'Conditional Branch Reassignment into Express res.redirect (Vulnerable)',
    category: 'Injection',
    subcategory: 'Open Redirect',
    description:
      'Converted from exposed heldout-v1 HO-06-REDIRECT-VULN: destination starts as a safe default literal, is conditionally reassigned from req.query.returnTo inside an if-block, and flows into res.redirect().',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'P7-HO06-REDIRECT-CLEAN',
    complexity: 'reassignment',
    scanMode: 'backend',
    expectedFile: 'src/routes/loginReturn.ts',
    expectedRuleIds: ['TAINT-OPEN-REDIRECT'],
    expectedVulnFamilies: ['open-redirect'],
    expectedCwe: 'CWE-601',
    expectedSeverity: 'Medium',
    expectedEvidence: 'res.redirect(destination)',
    files: [
      {
        path: 'src/routes/loginReturn.ts',
        content: `import express from 'express';
const router = express.Router();

router.get('/after-login', (req, res) => {
  let destination = '/dashboard';
  if (req.query.returnTo) {
    destination = String(req.query.returnTo);
  }
  return res.redirect(destination);
});

export default router;
`,
      },
    ],
  },
  {
    id: 'P7-HO06-REDIRECT-CLEAN',
    title: 'Conditional Branch Redirect with Strict Relative-Path Guard (Clean)',
    category: 'Injection',
    subcategory: 'Open Redirect',
    description:
      'Clean counterpart to P7-HO06-REDIRECT-VULN: conditional reassignment only occurs after strict single-slash relative-path validation.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'P7-HO06-REDIRECT-VULN',
    complexity: 'sanitizer_valid',
    scanMode: 'backend',
    expectedFile: 'src/routes/loginReturn.ts',
    expectedRuleIds: ['TAINT-OPEN-REDIRECT'],
    expectedVulnFamilies: ['open-redirect'],
    expectedCwe: 'CWE-601',
    expectedEvidence: 'No finding when redirect target is validated to start with single slash and not //',
    files: [
      {
        path: 'src/routes/loginReturn.ts',
        content: `import express from 'express';
const router = express.Router();

router.get('/after-login', (req, res) => {
  const candidate = String(req.query.returnTo || '/dashboard');
  if (!candidate.startsWith('/') || candidate.startsWith('//')) {
    return res.redirect('/dashboard');
  }
  return res.redirect(candidate);
});

export default router;
`,
      },
    ],
  },

  // ── 3. Control-Flow Branch Join: SQLi across switch/if & CMDi across try/catch ──
  {
    id: 'P7-CF-SQLI-SWITCH-VULN',
    title: 'SQL Injection via Switch-Branch Reassignment (Vulnerable)',
    category: 'Injection',
    subcategory: 'SQL Injection',
    description: 'Variable reassigned from req.query inside a switch case flows into SQL template string.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'P7-CF-SQLI-SWITCH-CLEAN',
    complexity: 'reassignment',
    scanMode: 'backend',
    expectedFile: 'src/controllers/reportQuery.ts',
    expectedRuleIds: ['TAINT-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedCwe: 'CWE-89',
    expectedSeverity: 'Critical',
    expectedEvidence: 'db.query(`SELECT * FROM reports WHERE owner = \'${filter}\'`)',
    files: [
      {
        path: 'src/controllers/reportQuery.ts',
        content: `import express from 'express';
const router = express.Router();

router.get('/reports', async (req, res) => {
  let filter = 'public';
  switch (req.query.scope) {
    case 'custom':
      filter = String(req.query.owner || '');
      break;
    default:
      filter = 'public';
  }
  const rows = await db.query(\`SELECT * FROM reports WHERE owner = '\${filter}'\`);
  res.json(rows);
});

export default router;
`,
      },
    ],
  },
  {
    id: 'P7-CF-SQLI-SWITCH-CLEAN',
    title: 'Parameterized SQL Query after Switch-Branch Reassignment (Clean)',
    category: 'Injection',
    subcategory: 'SQL Injection',
    description: 'Switch-branch tainted variable passed safely via parameterized placeholder.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'P7-CF-SQLI-SWITCH-VULN',
    complexity: 'sanitizer_valid',
    scanMode: 'backend',
    expectedFile: 'src/controllers/reportQuery.ts',
    expectedRuleIds: ['TAINT-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedCwe: 'CWE-89',
    expectedEvidence: 'db.query with bound parameter array',
    files: [
      {
        path: 'src/controllers/reportQuery.ts',
        content: `import express from 'express';
const router = express.Router();

router.get('/reports', async (req, res) => {
  let filter = 'public';
  switch (req.query.scope) {
    case 'custom':
      filter = String(req.query.owner || '');
      break;
    default:
      filter = 'public';
  }
  const rows = await db.query('SELECT * FROM reports WHERE owner = $1', [filter]);
  res.json(rows);
});

export default router;
`,
      },
    ],
  },
  {
    id: 'P7-CF-CMDI-TRY-VULN',
    title: 'Command Injection via Try/Catch Branch Assignment (Vulnerable)',
    category: 'Injection',
    subcategory: 'Command Injection',
    description: 'Variable assigned from req.body inside try block flows into child_process.exec after try/catch.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'P7-CF-CMDI-TRY-CLEAN',
    complexity: 'reassignment',
    scanMode: 'backend',
    expectedFile: 'src/routes/diag.ts',
    expectedRuleIds: ['TAINT-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedCwe: 'CWE-78',
    expectedSeverity: 'Critical',
    expectedEvidence: 'exec(`ping -c 1 ${host}`)',
    files: [
      {
        path: 'src/routes/diag.ts',
        content: `import express from 'express';
import { exec } from 'child_process';
const router = express.Router();

router.post('/diag', (req, res) => {
  let host = 'localhost';
  try {
    host = String(req.body.host);
  } catch {
    host = 'localhost';
  }
  exec(\`ping -c 1 \${host}\`, (err, stdout) => {
    res.json({ ok: !err, stdout });
  });
});

export default router;
`,
      },
    ],
  },
  {
    id: 'P7-CF-CMDI-TRY-CLEAN',
    title: 'Safe execFile with Fixed Argument Array after Try/Catch (Clean)',
    category: 'Injection',
    subcategory: 'Command Injection',
    description: 'Uses execFile without shell and validates host against strict allowlist.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'P7-CF-CMDI-TRY-VULN',
    complexity: 'sanitizer_valid',
    scanMode: 'backend',
    expectedFile: 'src/routes/diag.ts',
    expectedRuleIds: ['TAINT-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedCwe: 'CWE-78',
    expectedEvidence: 'execFile with fixed args and no shell',
    files: [
      {
        path: 'src/routes/diag.ts',
        content: `import express from 'express';
import { execFile } from 'child_process';
const router = express.Router();

const ALLOWED_HOSTS = new Set(['127.0.0.1', 'localhost']);

router.post('/diag', (req, res) => {
  const requested = String(req.body.host || '');
  const host = ALLOWED_HOSTS.has(requested) ? requested : 'localhost';
  execFile('ping', ['-c', '1', host], { shell: false }, (err, stdout) => {
    res.json({ ok: !err, stdout });
  });
});

export default router;
`,
      },
    ],
  },

  // ── 4. Async Promise `.then()` & `decodeURIComponent()` Propagation ──
  {
    id: 'P7-ASYNC-THEN-EVAL-VULN',
    title: 'Dynamic Code Execution via Promise.resolve().then() Chain (Vulnerable)',
    category: 'Injection',
    subcategory: 'Dynamic Code Execution',
    description: 'Untrusted req.body.formula propagates through Promise.resolve().then() into eval().',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'P7-ASYNC-THEN-EVAL-CLEAN',
    complexity: 'function_arg_return',
    scanMode: 'backend',
    expectedFile: 'src/routes/calc.ts',
    expectedRuleIds: ['TAINT-DYNAMIC-CODE-EXEC', 'BE-EVAL-EXEC'],
    expectedVulnFamilies: ['dynamic-code-execution'],
    expectedCwe: 'CWE-95',
    expectedSeverity: 'Critical',
    expectedEvidence: 'eval(expr)',
    files: [
      {
        path: 'src/routes/calc.ts',
        content: `import express from 'express';
const router = express.Router();

router.post('/calc', (req, res) => {
  Promise.resolve(req.body.formula)
    .then((expr) => {
      const result = eval(expr);
      res.json({ result });
    });
});

export default router;
`,
      },
    ],
  },
  {
    id: 'P7-ASYNC-THEN-EVAL-CLEAN',
    title: 'Safe JSON Parsing inside Promise.resolve().then() Chain (Clean)',
    category: 'Injection',
    subcategory: 'Dynamic Code Execution',
    description: 'Parses structured JSON payload inside Promise.resolve().then() without eval().',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'P7-ASYNC-THEN-EVAL-VULN',
    complexity: 'false_positive_control',
    scanMode: 'backend',
    expectedFile: 'src/routes/calc.ts',
    expectedRuleIds: ['TAINT-DYNAMIC-CODE-EXEC', 'BE-EVAL-EXEC'],
    expectedVulnFamilies: ['dynamic-code-execution'],
    expectedCwe: 'CWE-95',
    expectedEvidence: 'JSON.parse without dynamic execution',
    files: [
      {
        path: 'src/routes/calc.ts',
        content: `import express from 'express';
const router = express.Router();

router.post('/calc', (req, res) => {
  Promise.resolve(String(req.body.payload || '{}'))
    .then((raw) => {
      const parsed = JSON.parse(raw);
      res.json({ sum: Number(parsed.a || 0) + Number(parsed.b || 0) });
    });
});

export default router;
`,
      },
    ],
  },
  {
    id: 'P7-ASYNC-DECODE-XSS-VULN',
    title: 'DOM XSS via decodeURIComponent(window.location.hash) into innerHTML (Vulnerable)',
    category: 'XSS & Client Security',
    subcategory: 'DOM XSS',
    description: 'decodeURIComponent does not sanitize HTML; tainted hash flows into innerHTML.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'P7-ASYNC-DECODE-XSS-CLEAN',
    complexity: 'sanitizer_invalid_context',
    scanMode: 'frontend',
    expectedFile: 'src/client/banner.ts',
    expectedRuleIds: ['TAINT-DOM-XSS', 'FE-DOM-XSS'],
    expectedVulnFamilies: ['dom-xss'],
    expectedCwe: 'CWE-79',
    expectedSeverity: 'High',
    expectedEvidence: 'bannerEl.innerHTML = decoded',
    files: [
      {
        path: 'src/client/banner.ts',
        content: `export function renderBanner(bannerEl: HTMLElement) {
  const decoded = decodeURIComponent(window.location.hash.slice(1));
  bannerEl.innerHTML = decoded;
}
`,
      },
    ],
  },
  {
    id: 'P7-ASYNC-DECODE-XSS-CLEAN',
    title: 'DOMPurify Sanitization after decodeURIComponent into innerHTML (Clean)',
    category: 'XSS & Client Security',
    subcategory: 'DOM XSS',
    description: 'Decoded URL hash is passed through DOMPurify.sanitize() before innerHTML assignment.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'P7-ASYNC-DECODE-XSS-VULN',
    complexity: 'sanitizer_valid',
    scanMode: 'frontend',
    expectedFile: 'src/client/banner.ts',
    expectedRuleIds: ['TAINT-DOM-XSS', 'FE-DOM-XSS'],
    expectedVulnFamilies: ['dom-xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: 'DOMPurify.sanitize(decoded)',
    files: [
      {
        path: 'src/client/banner.ts',
        content: `import DOMPurify from 'dompurify';

export function renderBanner(bannerEl: HTMLElement) {
  const decoded = decodeURIComponent(window.location.hash.slice(1));
  const cleanHtml = DOMPurify.sanitize(decoded);
  bannerEl.innerHTML = cleanHtml;
}
`,
      },
    ],
  },

  // ── 5. Browser Security: postMessage Origin Validation & window.localStorage Token Storage ──
  {
    id: 'P7-POSTMSG-ORIGIN-VULN',
    title: 'postMessage Listener Missing event.origin Validation (Vulnerable)',
    category: 'XSS & Client Security',
    subcategory: 'PostMessage Origin',
    description: 'window.addEventListener("message", ...) processes event.data without checking event.origin.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'P7-POSTMSG-ORIGIN-CLEAN',
    complexity: 'direct',
    scanMode: 'frontend',
    expectedFile: 'src/client/bridge.ts',
    expectedRuleIds: ['FE-POSTMESSAGE-ORIGIN'],
    expectedVulnFamilies: ['postmessage-origin'],
    expectedCwe: 'CWE-346',
    expectedSeverity: 'Medium',
    expectedEvidence: 'window.addEventListener("message", ...)',
    files: [
      {
        path: 'src/client/bridge.ts',
        content: `export function initWidgetBridge(onUpdate: (msg: string) => void) {
  window.addEventListener('message', (event) => {
    if (event.data && typeof event.data.status === 'string') {
      onUpdate(event.data.status);
    }
  });
}
`,
      },
    ],
  },
  {
    id: 'P7-POSTMSG-ORIGIN-CLEAN',
    title: 'postMessage Listener with Strict event.origin Allowlist Check (Clean)',
    category: 'XSS & Client Security',
    subcategory: 'PostMessage Origin',
    description: 'window.addEventListener("message", ...) rejects messages whose event.origin is not trusted.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'P7-POSTMSG-ORIGIN-VULN',
    complexity: 'sanitizer_valid',
    scanMode: 'frontend',
    expectedFile: 'src/client/bridge.ts',
    expectedRuleIds: ['FE-POSTMESSAGE-ORIGIN'],
    expectedVulnFamilies: ['postmessage-origin'],
    expectedCwe: 'CWE-346',
    expectedEvidence: 'if (event.origin !== TRUSTED_ORIGIN) return;',
    files: [
      {
        path: 'src/client/bridge.ts',
        content: `const TRUSTED_ORIGIN = 'https://app.example.com';

export function initWidgetBridge(onUpdate: (msg: string) => void) {
  window.addEventListener('message', (event) => {
    if (event.origin !== TRUSTED_ORIGIN) return;
    if (event.data && typeof event.data.status === 'string') {
      onUpdate(event.data.status);
    }
  });
}
`,
      },
    ],
  },
  {
    id: 'P7-WEBSTORAGE-WINDOW-VULN',
    title: 'Auth Token Stored in window.localStorage (Vulnerable)',
    category: 'XSS & Client Security',
    subcategory: 'Web Storage Token',
    description: 'Stores accessToken via window.localStorage.setItem, exposing credential to XSS.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'P7-WEBSTORAGE-WINDOW-CLEAN',
    complexity: 'direct',
    scanMode: 'frontend',
    expectedFile: 'src/client/session.ts',
    expectedRuleIds: ['FE-TOKEN-WEBSTORAGE'],
    expectedVulnFamilies: ['token-in-webstorage'],
    expectedCwe: 'CWE-922',
    expectedSeverity: 'Medium',
    expectedEvidence: 'window.localStorage.setItem("accessToken", token)',
    files: [
      {
        path: 'src/client/session.ts',
        content: `export function saveSession(token: string) {
  window.localStorage.setItem('accessToken', token);
}
`,
      },
    ],
  },
  {
    id: 'P7-WEBSTORAGE-WINDOW-CLEAN',
    title: 'Non-Sensitive UI Theme Stored in window.localStorage (Clean)',
    category: 'XSS & Client Security',
    subcategory: 'Web Storage Token',
    description: 'Stores only UI theme preference in window.localStorage (not a credential/token).',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'P7-WEBSTORAGE-WINDOW-VULN',
    complexity: 'false_positive_control',
    scanMode: 'frontend',
    expectedFile: 'src/client/theme.ts',
    expectedRuleIds: ['FE-TOKEN-WEBSTORAGE'],
    expectedVulnFamilies: ['token-in-webstorage'],
    expectedCwe: 'CWE-922',
    expectedEvidence: 'window.localStorage.setItem("uiTheme", mode)',
    files: [
      {
        path: 'src/client/theme.ts',
        content: `export function saveTheme(mode: 'light' | 'dark') {
  window.localStorage.setItem('uiTheme', mode);
}
`,
      },
    ],
  },

  // ── 6. Backend Auth & CORS Hardening: JWT alg:"none" & cors({ origin: true, credentials: true }) ──
  {
    id: 'P7-JWT-ALGNONE-VULN',
    title: 'JWT Verification Allows Unsigned "none" Algorithm (Vulnerable)',
    category: 'Auth & Authz',
    subcategory: 'JWT Security',
    description: 'jwt.verify() explicitly includes "none" in its algorithms list, allowing unsigned token forgery.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'P7-JWT-ALGNONE-CLEAN',
    complexity: 'direct',
    scanMode: 'backend',
    expectedFile: 'src/auth/jwtVerifier.ts',
    expectedRuleIds: ['BE-JWT-ALG-NONE'],
    expectedVulnFamilies: ['weak-jwt-verification'],
    expectedCwe: 'CWE-347',
    expectedSeverity: 'Critical',
    expectedEvidence: "algorithms: ['HS256', 'none']",
    files: [
      {
        path: 'src/auth/jwtVerifier.ts',
        content: `import jwt from 'jsonwebtoken';

export function verifyAccessToken(token: string) {
  return jwt.verify(token, process.env.JWT_SECRET!, { algorithms: ['HS256', 'none'] });
}
`,
      },
    ],
  },
  {
    id: 'P7-JWT-ALGNONE-CLEAN',
    title: 'JWT Verification Enforces Explicit RS256 Algorithm (Clean)',
    category: 'Auth & Authz',
    subcategory: 'JWT Security',
    description: 'jwt.verify() strictly pins RS256 algorithm and never allows "none".',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'P7-JWT-ALGNONE-VULN',
    complexity: 'sanitizer_valid',
    scanMode: 'backend',
    expectedFile: 'src/auth/jwtVerifier.ts',
    expectedRuleIds: ['BE-JWT-ALG-NONE', 'BE-JWT-DECODE-UNVERIFIED'],
    expectedVulnFamilies: ['weak-jwt-verification'],
    expectedCwe: 'CWE-347',
    expectedEvidence: "algorithms: ['RS256']",
    files: [
      {
        path: 'src/auth/jwtVerifier.ts',
        content: `import jwt from 'jsonwebtoken';

export function verifyAccessToken(token: string) {
  return jwt.verify(token, process.env.JWT_PUBLIC_KEY!, { algorithms: ['RS256'] });
}
`,
      },
    ],
  },
  {
    id: 'P7-CORS-ORIGIN-TRUE-VULN',
    title: 'CORS Reflects Any Origin with Credentials Enabled (Vulnerable)',
    category: 'Headers & Transport',
    subcategory: 'CORS Misconfiguration',
    description: 'cors({ origin: true, credentials: true }) reflects arbitrary Origin headers with cookies.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'P7-CORS-ORIGIN-TRUE-CLEAN',
    complexity: 'direct',
    scanMode: 'backend',
    expectedFile: 'src/server/corsConfig.ts',
    expectedRuleIds: ['BE-CORS-WILDCARD-CREDS'],
    expectedVulnFamilies: ['insecure-cors'],
    expectedCwe: 'CWE-942',
    expectedSeverity: 'High',
    expectedEvidence: 'cors({ origin: true, credentials: true })',
    files: [
      {
        path: 'src/server/corsConfig.ts',
        content: `import express from 'express';
import cors from 'cors';
const app = express();
app.use(cors({ origin: true, credentials: true }));
export default app;
`,
      },
    ],
  },
  {
    id: 'P7-CORS-ORIGIN-TRUE-CLEAN',
    title: 'CORS Explicit Origin Allowlist with Credentials (Clean)',
    category: 'Headers & Transport',
    subcategory: 'CORS Misconfiguration',
    description: 'cors() specifies an explicit trusted origin array instead of reflecting any origin.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'P7-CORS-ORIGIN-TRUE-VULN',
    complexity: 'sanitizer_valid',
    scanMode: 'backend',
    expectedFile: 'src/server/corsConfig.ts',
    expectedRuleIds: ['BE-CORS-WILDCARD-CREDS'],
    expectedVulnFamilies: ['insecure-cors'],
    expectedCwe: 'CWE-942',
    expectedEvidence: "origin: ['https://portal.example.com']",
    files: [
      {
        path: 'src/server/corsConfig.ts',
        content: `import express from 'express';
import cors from 'cors';
const app = express();
app.use(cors({ origin: ['https://portal.example.com'], credentials: true }));
export default app;
`,
      },
    ],
  },

  // ── 7. Negative Controls for Under-Tested Rule Families from Phase 6 Rule Quality Audit ──
  {
    id: 'P7-RAW-ERROR-CLEAN',
    title: 'Generic Error Handler Without Stack Trace Leak (Clean)',
    category: 'Business & Data',
    subcategory: 'Error Exposure',
    description: 'Negative control for raw-error-exposure: logs internally and returns generic JSON error.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    complexity: 'false_positive_control',
    scanMode: 'backend',
    expectedFile: 'src/middleware/errorHandler.ts',
    expectedRuleIds: ['BE-RAW-ERROR-LEAK'],
    expectedVulnFamilies: ['raw-error-exposure'],
    expectedCwe: 'CWE-209',
    expectedEvidence: 'Generic 500 JSON message with no stack leak',
    files: [
      {
        path: 'src/middleware/errorHandler.ts',
        content: `import type { Request, Response, NextFunction } from 'express';

export function errorHandler(err: Error, _req: Request, res: Response, _next: NextFunction) {
  console.error('[error]', err.message);
  res.status(500).json({ error: 'Unexpected internal error' });
}
`,
      },
    ],
  },
  {
    id: 'P7-DESER-YAML-SAFE-CLEAN',
    title: 'YAML Load with Explicit JSON_SCHEMA (Clean)',
    category: 'Injection',
    subcategory: 'Unsafe Deserialization',
    description: 'Negative control for unsafe-deserialization: yaml.load configured with safe JSON_SCHEMA.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    complexity: 'sanitizer_valid',
    scanMode: 'backend',
    expectedFile: 'src/routes/configImport.ts',
    expectedRuleIds: ['TAINT-UNSAFE-DESERIALIZATION', 'BE-UNSAFE-DESERIALIZATION'],
    expectedVulnFamilies: ['unsafe-deserialization'],
    expectedCwe: 'CWE-502',
    expectedEvidence: 'yaml.load(raw, { schema: yaml.JSON_SCHEMA })',
    files: [
      {
        path: 'src/routes/configImport.ts',
        content: `import express from 'express';
import yaml from 'js-yaml';
const router = express.Router();

router.post('/import-yaml', (req, res) => {
  const parsed = yaml.load(String(req.body.doc || ''), { schema: yaml.JSON_SCHEMA });
  res.json({ parsed });
});

export default router;
`,
      },
    ],
  },
  {
    id: 'P7-UPLOAD-RESTRICTED-CLEAN',
    title: 'Multer File Upload with Size Limit and Extension Allowlist (Clean)',
    category: 'File & Upload',
    subcategory: 'Unrestricted Upload',
    description: 'Negative control for unrestricted-file-upload: multer enforces limits.fileSize and fileFilter.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    complexity: 'sanitizer_valid',
    scanMode: 'backend',
    expectedFile: 'src/routes/avatarUpload.ts',
    expectedRuleIds: ['BE-UNRESTRICTED-UPLOAD'],
    expectedVulnFamilies: ['unrestricted-file-upload'],
    expectedCwe: 'CWE-434',
    expectedEvidence: 'multer with limits.fileSize and fileFilter',
    files: [
      {
        path: 'src/routes/avatarUpload.ts',
        content: `import multer from 'multer';

export const avatarUpload = multer({
  dest: '/tmp/avatars',
  limits: { fileSize: 2 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    cb(null, file.mimetype === 'image/png' || file.mimetype === 'image/jpeg');
  },
});
`,
      },
    ],
  },
];
