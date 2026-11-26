import type { SyntheticFixtureCase } from '../types';

/**
 * Controlled Synthetic Vulnerability Test Corpus for Sentinel Evaluation Lab.
 *
 * Includes:
 * - Positive (vulnerable) and corresponding negative (clean control) fixtures across
 *   Injection, Frontend, Auth/Authz, API & Backend, Dependencies & Secrets, and Business/Data.
 * - Multi-step flows: direct source->sink, variable reassignment, function arguments & returns,
 *   field-sensitive object properties, destructuring, multi-file imports/exports,
 *   valid sanitizers, context-mismatched sanitizers, and false-positive controls.
 * - Explicitly labeled unsupported vulnerability classes so they are tracked transparently
 *   without corrupting Sentinel's supported-rule FN counts.
 */
export const SYNTHETIC_CORPUS: SyntheticFixtureCase[] = [
  // =========================================================================
  // 1. INJECTION VULNERABILITIES
  // =========================================================================
  {
    id: 'INJ-SQLI-01-VULN',
    title: 'SQL Injection via Direct Template Interpolation',
    category: 'Injection',
    subcategory: 'SQL Injection',
    description: 'Direct req.query.email interpolated into db.query() SQL string.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'INJ-SQLI-01-CLEAN',
    complexity: 'direct',
    expectedFile: 'server/routes/users.ts',
    expectedLine: 5,
    expectedRuleIds: ['TAINT-SQL-INJECTION', 'BE-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedCwe: 'CWE-89',
    expectedSeverity: 'Critical',
    expectedEvidence: 'db.query(`SELECT * FROM users WHERE email = \'${req.query.email}\'`)',
    files: [
      {
        path: 'server/routes/users.ts',
        content: `import express from 'express';
const router = express.Router();
router.get('/lookup', async (req, res) => {
  const email = req.query.email;
  const rows = await db.query(\`SELECT id, email FROM users WHERE email = '\${email}'\`);
  res.json(rows);
});
export default router;
`,
      },
    ],
  },
  {
    id: 'INJ-SQLI-01-CLEAN',
    title: 'Parameterized SQL Query (Clean Control)',
    category: 'Injection',
    subcategory: 'SQL Injection',
    description: 'Uses bound parameter placeholder $1 with separate parameter array.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'INJ-SQLI-01-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'server/routes/users.ts',
    expectedRuleIds: ['TAINT-SQL-INJECTION', 'BE-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedCwe: 'CWE-89',
    expectedEvidence: 'db.query("SELECT id, email FROM users WHERE email = $1", [email])',
    files: [
      {
        path: 'server/routes/users.ts',
        content: `import express from 'express';
const router = express.Router();
router.get('/lookup', async (req, res) => {
  const email = String(req.query.email || '');
  const rows = await db.query('SELECT id, email FROM users WHERE email = $1', [email]);
  res.json(rows);
});
export default router;
`,
      },
    ],
  },
  {
    id: 'INJ-SQLI-02-MULTIFILE-VULN',
    title: 'SQL Injection Across Multi-File Import, Destructuring & Function Return',
    category: 'Injection',
    subcategory: 'SQL Injection',
    description: 'Untrusted req.body destructured, passed to imported helper, returned as SQL string, and executed.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'INJ-SQLI-02-MULTIFILE-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'server/routes/orders.ts',
    expectedLine: 8,
    expectedRuleIds: ['TAINT-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedCwe: 'CWE-89',
    expectedSeverity: 'Critical',
    expectedEvidence: 'db.query(sql)',
    files: [
      {
        path: 'server/services/queryBuilder.ts',
        content: `export function buildOrderQuery(customerCode: string): string {
  const normalized = customerCode.trim();
  return "SELECT * FROM orders WHERE customer_code = '" + normalized + "'";
}
`,
      },
      {
        path: 'server/routes/orders.ts',
        content: `import express from 'express';
import { buildOrderQuery } from '../services/queryBuilder';
const router = express.Router();
router.post('/search', async (req, res) => {
  const { customerCode } = req.body;
  const payload = { code: customerCode, limit: 10 };
  const sql = buildOrderQuery(payload.code);
  const result = await db.query(sql);
  res.json(result);
});
`,
      },
    ],
  },
  {
    id: 'INJ-SQLI-02-MULTIFILE-CLEAN',
    title: 'Multi-File Field-Sensitive Clean Sibling Property (Clean Control)',
    category: 'Injection',
    subcategory: 'SQL Injection',
    description: 'Object has tainted property .code and clean constant property .status; only .status reaches SQL.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'INJ-SQLI-02-MULTIFILE-VULN',
    complexity: 'object_property',
    expectedFile: 'server/routes/orders.ts',
    expectedRuleIds: ['TAINT-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedCwe: 'CWE-89',
    expectedEvidence: 'buildStatusQuery(payload.status)',
    files: [
      {
        path: 'server/services/queryBuilder.ts',
        content: `export function buildStatusQuery(status: string): string {
  return "SELECT * FROM orders WHERE status = '" + status + "'";
}
`,
      },
      {
        path: 'server/routes/orders.ts',
        content: `import express from 'express';
import { buildStatusQuery } from '../services/queryBuilder';
const router = express.Router();
router.post('/search', async (req, res) => {
  const payload = { code: req.body.customerCode, status: 'PAID' };
  const sql = buildStatusQuery(payload.status);
  const result = await db.query(sql);
  res.json(result);
});
`,
      },
    ],
  },
  {
    id: 'INJ-SQLI-03-WRONG-SAN-VULN',
    title: 'Context-Mismatched Sanitizer: encodeURIComponent Does Not Prevent SQLi',
    category: 'Injection',
    subcategory: 'SQL Injection',
    description: 'encodeURIComponent() does not sanitize SQL quotes/operators; still vulnerable.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    complexity: 'sanitizer_invalid_context',
    expectedFile: 'server/routes/search.ts',
    expectedLine: 5,
    expectedRuleIds: ['TAINT-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedCwe: 'CWE-89',
    expectedSeverity: 'Critical',
    expectedEvidence: 'db.query(`SELECT * FROM items WHERE slug = \'${safe}\'`)',
    files: [
      {
        path: 'server/routes/search.ts',
        content: `import express from 'express';
const router = express.Router();
router.get('/items', async (req, res) => {
  const safe = encodeURIComponent(req.query.q);
  const rows = await db.query(\`SELECT * FROM items WHERE slug = '\${safe}'\`);
  res.json(rows);
});
`,
      },
    ],
  },
  {
    id: 'INJ-NOSQLI-01-VULN',
    title: 'NoSQL Operator Injection via Mongoose findOne(req.body)',
    category: 'Injection',
    subcategory: 'NoSQL Injection',
    description: 'Untrusted req.body object passed directly to Mongoose User.findOne().',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'INJ-NOSQLI-01-CLEAN',
    complexity: 'direct',
    expectedFile: 'server/routes/login.ts',
    expectedLine: 5,
    expectedRuleIds: ['TAINT-NOSQL-INJECTION', 'BE-NOSQL-INJECTION'],
    expectedVulnFamilies: ['nosql-injection'],
    expectedCwe: 'CWE-943',
    expectedSeverity: 'Critical',
    expectedEvidence: 'User.findOne({ username: req.body.username, password: req.body.password })',
    files: [
      {
        path: 'server/routes/login.ts',
        content: `import express from 'express';
import mongoose from 'mongoose';
const User = mongoose.model('User');
const router = express.Router();
router.post('/login', async (req, res) => {
  const user = await User.findOne({ username: req.body.username, password: req.body.password });
  res.json({ ok: Boolean(user) });
});
`,
      },
    ],
  },
  {
    id: 'INJ-NOSQLI-01-CLEAN',
    title: 'NoSQL Query with Explicit String() Scalar Coercion (Clean Control)',
    category: 'Injection',
    subcategory: 'NoSQL Injection',
    description: 'Coerces fields via String() before passing to User.findOne().',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'INJ-NOSQLI-01-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'server/routes/login.ts',
    expectedRuleIds: ['TAINT-NOSQL-INJECTION', 'BE-NOSQL-INJECTION'],
    expectedVulnFamilies: ['nosql-injection'],
    expectedCwe: 'CWE-943',
    expectedEvidence: 'User.findOne({ username: String(req.body.username) })',
    files: [
      {
        path: 'server/routes/login.ts',
        content: `import express from 'express';
import mongoose from 'mongoose';
const User = mongoose.model('User');
const router = express.Router();
router.post('/login', async (req, res) => {
  const username = String(req.body.username || '');
  const user = await User.findOne({ username });
  res.json({ ok: Boolean(user) });
});
`,
      },
    ],
  },
  {
    id: 'INJ-NOSQLI-02-FP-ARRAY-CLEAN',
    title: 'False Positive Control: JavaScript Array.prototype.find() Is Not NoSQLi',
    category: 'Injection',
    subcategory: 'NoSQL Injection',
    description: 'Standard JS array.find(callback) with req.params must not trigger NoSQL injection.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    complexity: 'false_positive_control',
    expectedFile: 'server/routes/catalog.ts',
    expectedRuleIds: ['TAINT-NOSQL-INJECTION', 'BE-NOSQL-INJECTION'],
    expectedVulnFamilies: ['nosql-injection'],
    expectedEvidence: 'catalog.find((item) => item.id === req.params.id)',
    files: [
      {
        path: 'server/routes/catalog.ts',
        content: `import express from 'express';
const catalog = [{ id: '1', name: 'Widget' }];
const router = express.Router();
router.get('/item/:id', (req, res) => {
  const item = catalog.find((entry) => entry.id === req.params.id);
  res.json(item || null);
});
`,
      },
    ],
  },
  {
    id: 'INJ-CMDI-01-VULN',
    title: 'OS Command Injection via Reassigned Variable into child_process.exec',
    category: 'Injection',
    subcategory: 'Command Injection',
    description: 'req.query.host reassigned and passed into child_process.exec().',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'INJ-CMDI-01-CLEAN',
    complexity: 'reassignment',
    expectedFile: 'server/routes/diagnostics.ts',
    expectedLine: 7,
    expectedRuleIds: ['TAINT-CMD-INJECTION', 'BE-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedCwe: 'CWE-78',
    expectedSeverity: 'Critical',
    expectedEvidence: 'exec("ping -c 1 " + target)',
    files: [
      {
        path: 'server/routes/diagnostics.ts',
        content: `import express from 'express';
import { exec } from 'child_process';
const router = express.Router();
router.get('/ping', (req, res) => {
  let target = req.query.host;
  const cmd = 'ping -c 1 ' + target;
  exec(cmd, (err, stdout) => res.send(stdout || String(err)));
});
`,
      },
    ],
  },
  {
    id: 'INJ-CMDI-01-CLEAN',
    title: 'Constant Safe execFile Without Shell Interpolation (Clean Control)',
    category: 'Injection',
    subcategory: 'Command Injection',
    description: 'Calls execFile with static binary and constant args array.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'INJ-CMDI-01-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'server/routes/diagnostics.ts',
    expectedRuleIds: ['TAINT-CMD-INJECTION', 'BE-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedCwe: 'CWE-78',
    expectedEvidence: 'execFile("uptime", ["-p"])',
    files: [
      {
        path: 'server/routes/diagnostics.ts',
        content: `import express from 'express';
import { execFile } from 'child_process';
const router = express.Router();
router.get('/uptime', (_req, res) => {
  execFile('uptime', ['-p'], (_err, stdout) => res.json({ uptime: stdout.trim() }));
});
`,
      },
    ],
  },
  {
    id: 'INJ-CODE-01-VULN',
    title: 'Server-Side Dynamic Code Injection via eval(req.body.formula)',
    category: 'Injection',
    subcategory: 'Code Injection',
    description: 'User-controlled expression passed into eval() on Express route.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'INJ-CODE-01-CLEAN',
    complexity: 'direct',
    expectedFile: 'server/routes/calc.ts',
    expectedLine: 5,
    expectedRuleIds: ['TAINT-DYNAMIC-CODE-EXEC', 'BE-DYNAMIC-CODE-EXEC'],
    expectedVulnFamilies: ['dynamic-code-execution'],
    expectedCwe: 'CWE-95',
    expectedSeverity: 'Critical',
    expectedEvidence: 'eval(req.body.formula)',
    files: [
      {
        path: 'server/routes/calc.ts',
        content: `import express from 'express';
const router = express.Router();
router.post('/calc', (req, res) => {
  const formula = req.body.formula;
  const output = eval(formula);
  res.json({ output });
});
`,
      },
    ],
  },
  {
    id: 'INJ-CODE-01-CLEAN',
    title: 'Safe JSON.parse Instead of eval (Clean Control)',
    category: 'Injection',
    subcategory: 'Code Injection',
    description: 'Uses JSON.parse() with explicit numeric addition instead of eval().',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'INJ-CODE-01-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'server/routes/calc.ts',
    expectedRuleIds: ['TAINT-DYNAMIC-CODE-EXEC', 'BE-DYNAMIC-CODE-EXEC'],
    expectedVulnFamilies: ['dynamic-code-execution'],
    expectedEvidence: 'Number(req.body.a) + Number(req.body.b)',
    files: [
      {
        path: 'server/routes/calc.ts',
        content: `import express from 'express';
const router = express.Router();
router.post('/calc', (req, res) => {
  const output = Number(req.body.a) + Number(req.body.b);
  res.json({ output });
});
`,
      },
    ],
  },
  {
    id: 'INJ-LDAP-01-UNSUPPORTED',
    title: 'LDAP Filter Injection (Explicitly Unsupported V1 Category)',
    category: 'Injection',
    subcategory: 'LDAP Injection',
    description: 'Unsanitized user input interpolated into ldapjs search filter.',
    supportStatus: 'unsupported',
    unsupportedReason: 'Sentinel V1 has no LDAP sink/filter rule (CWE-90). Tracked explicitly as unsupported.',
    expectedResult: 'unsupported',
    complexity: 'direct',
    expectedFile: 'server/routes/ldap.ts',
    expectedLine: 5,
    expectedRuleIds: [],
    expectedVulnFamilies: ['ldap-injection'],
    expectedCwe: 'CWE-90',
    expectedSeverity: 'High',
    expectedEvidence: 'ldapClient.search(baseDn, { filter: `(uid=${req.query.user})` })',
    files: [
      {
        path: 'server/routes/ldap.ts',
        content: `import express from 'express';
const router = express.Router();
router.get('/ldap', (req, res) => {
  const filter = \`(uid=\${req.query.user})\`;
  ldapClient.search('dc=example,dc=com', { filter }, (_err, data) => res.json(data));
});
`,
      },
    ],
  },
  {
    id: 'INJ-SSTI-01-UNSUPPORTED',
    title: 'Server-Side Template Injection via pug.render() (Explicitly Unsupported V1 Category)',
    category: 'Injection',
    subcategory: 'Template Injection',
    description: 'User input concatenated into raw template string rendered by pug.render().',
    supportStatus: 'unsupported',
    unsupportedReason: 'Sentinel V1 does not include a server-side template engine SSTI sink rule (CWE-1336).',
    expectedResult: 'unsupported',
    complexity: 'direct',
    expectedFile: 'server/routes/template.ts',
    expectedLine: 5,
    expectedRuleIds: [],
    expectedVulnFamilies: ['template-injection'],
    expectedCwe: 'CWE-1336',
    expectedSeverity: 'Critical',
    expectedEvidence: 'pug.render("p Hello " + req.query.name)',
    files: [
      {
        path: 'server/routes/template.ts',
        content: `import express from 'express';
import pug from 'pug';
const router = express.Router();
router.get('/greet', (req, res) => {
  const html = pug.render('p Hello ' + req.query.name);
  res.send(html);
});
`,
      },
    ],
  },

  // =========================================================================
  // 2. FRONTEND VULNERABILITIES
  // =========================================================================
  {
    id: 'FE-XSS-01-DOM-VULN',
    title: 'DOM-Based XSS via URLSearchParams -> innerHTML',
    category: 'Frontend',
    subcategory: 'DOM-based XSS',
    description: 'Reads window.location.search via URLSearchParams and assigns directly to innerHTML.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'FE-XSS-01-DOM-CLEAN',
    complexity: 'reassignment',
    scanMode: 'frontend',
    expectedFile: 'src/components/Banner.tsx',
    expectedLine: 5,
    expectedRuleIds: ['TAINT-DOM-XSS', 'FE-DOM-XSS'],
    expectedVulnFamilies: ['dom-xss'],
    expectedCwe: 'CWE-79',
    expectedSeverity: 'High',
    expectedEvidence: 'el.innerHTML = msg',
    files: [
      {
        path: 'src/components/Banner.tsx',
        content: `export function renderBanner(el: HTMLElement) {
  const params = new URLSearchParams(window.location.search);
  const msg = params.get('msg') || '';
  el.innerHTML = msg;
}
`,
      },
    ],
  },
  {
    id: 'FE-XSS-01-DOM-CLEAN',
    title: 'DOMPurify Sanitized innerHTML (Clean Control)',
    category: 'Frontend',
    subcategory: 'DOM-based XSS',
    description: 'Sanitizes URL parameter with DOMPurify.sanitize() before innerHTML assignment.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'FE-XSS-01-DOM-VULN',
    complexity: 'sanitizer_valid',
    scanMode: 'frontend',
    expectedFile: 'src/components/Banner.tsx',
    expectedRuleIds: ['TAINT-DOM-XSS', 'FE-DOM-XSS'],
    expectedVulnFamilies: ['dom-xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: 'DOMPurify.sanitize(msg)',
    files: [
      {
        path: 'src/components/Banner.tsx',
        content: `import DOMPurify from 'dompurify';
export function renderBanner(el: HTMLElement) {
  const params = new URLSearchParams(window.location.search);
  const msg = params.get('msg') || '';
  const clean = DOMPurify.sanitize(msg);
  el.innerHTML = clean;
}
`,
      },
    ],
  },
  {
    id: 'FE-XSS-02-REACT-HTML-VULN',
    title: 'Unsafe HTML Rendering via React dangerouslySetInnerHTML',
    category: 'Frontend',
    subcategory: 'Unsafe HTML Rendering',
    description: 'Renders dynamic API/user HTML in JSX dangerouslySetInnerHTML without sanitization.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'FE-XSS-02-REACT-HTML-CLEAN',
    complexity: 'direct',
    scanMode: 'frontend',
    expectedFile: 'src/components/CommentCard.tsx',
    expectedLine: 3,
    expectedRuleIds: ['FE-XSS-DANGEROUS-HTML', 'TAINT-DOM-XSS'],
    expectedVulnFamilies: ['dom-xss'],
    expectedCwe: 'CWE-79',
    expectedSeverity: 'High',
    expectedEvidence: 'dangerouslySetInnerHTML={{ __html: commentHtml }}',
    files: [
      {
        path: 'src/components/CommentCard.tsx',
        content: `import React from 'react';
export function CommentCard({ commentHtml }: { commentHtml: string }) {
  return <article dangerouslySetInnerHTML={{ __html: commentHtml }} />;
}
`,
      },
    ],
  },
  {
    id: 'FE-XSS-02-REACT-HTML-CLEAN',
    title: 'Safe JSX Text Interpolation (Clean Control)',
    category: 'Frontend',
    subcategory: 'Unsafe HTML Rendering',
    description: 'Renders dynamic text safely as JSX child or constant static HTML.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'FE-XSS-02-REACT-HTML-VULN',
    complexity: 'false_positive_control',
    scanMode: 'frontend',
    expectedFile: 'src/components/CommentCard.tsx',
    expectedRuleIds: ['FE-XSS-DANGEROUS-HTML', 'TAINT-DOM-XSS'],
    expectedVulnFamilies: ['dom-xss'],
    expectedEvidence: '<article>{commentText}</article>',
    files: [
      {
        path: 'src/components/CommentCard.tsx',
        content: `import React from 'react';
export function CommentCard({ commentText }: { commentText: string }) {
  return <article>{commentText}</article>;
}
`,
      },
    ],
  },
  {
    id: 'FE-XSS-03-STORED-API-VULN',
    title: 'Stored XSS Pattern: Untrusted API Response -> insertAdjacentHTML',
    category: 'Frontend',
    subcategory: 'Stored XSS Patterns',
    description: 'Reads stored comment from fetch() response.json() and injects into insertAdjacentHTML.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    complexity: 'reassignment',
    scanMode: 'frontend',
    expectedFile: 'src/client/feed.ts',
    expectedLine: 5,
    expectedRuleIds: ['TAINT-DOM-XSS', 'FE-DOM-XSS'],
    expectedVulnFamilies: ['dom-xss'],
    expectedCwe: 'CWE-79',
    expectedSeverity: 'High',
    expectedEvidence: 'container.insertAdjacentHTML("beforeend", body.html)',
    files: [
      {
        path: 'src/client/feed.ts',
        content: `export async function loadFeed(container: HTMLElement) {
  const resp = await fetch('/api/comments');
  const body = await resp.json();
  container.insertAdjacentHTML('beforeend', body.html);
}
`,
      },
    ],
  },
  {
    id: 'FE-XSS-04-REFLECTED-SERVER-UNSUPPORTED',
    title: 'Server-Side Reflected XSS via Express res.send(req.query.q) (Baseline Gap Check)',
    category: 'Frontend',
    subcategory: 'Reflected XSS',
    description: 'Express route echoes unsanitized req.query.q directly inside HTML string via res.send().',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    complexity: 'direct',
    expectedFile: 'server/routes/echo.ts',
    expectedLine: 4,
    expectedRuleIds: ['TAINT-REFLECTED-XSS', 'BE-REFLECTED-XSS'],
    expectedVulnFamilies: ['reflected-xss', 'dom-xss'],
    expectedCwe: 'CWE-79',
    expectedSeverity: 'High',
    expectedEvidence: 'res.send(`<h1>Results for ${req.query.q}</h1>`)',
    files: [
      {
        path: 'server/routes/echo.ts',
        content: `import express from 'express';
const router = express.Router();
router.get('/search', (req, res) => {
  res.send(\`<h1>Results for \${req.query.q}</h1>\`);
});
`,
      },
    ],
  },
  {
    id: 'FE-URL-01-REDIRECT-VULN',
    title: 'Unsafe URL Handling / Open Redirect via window.location.href',
    category: 'Frontend',
    subcategory: 'Unsafe URL Handling',
    description: 'Assigns untrusted query param directly to window.location.href without relative-path guard.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'FE-URL-01-REDIRECT-CLEAN',
    complexity: 'direct',
    scanMode: 'frontend',
    expectedFile: 'src/client/redirect.ts',
    expectedLine: 4,
    expectedRuleIds: ['TAINT-OPEN-REDIRECT', 'FE-OPEN-REDIRECT'],
    expectedVulnFamilies: ['open-redirect'],
    expectedCwe: 'CWE-601',
    expectedSeverity: 'Medium',
    expectedEvidence: 'window.location.href = nextUrl',
    files: [
      {
        path: 'src/client/redirect.ts',
        content: `export function followReturnUrl() {
  const params = new URLSearchParams(window.location.search);
  const nextUrl = params.get('next') || '/home';
  window.location.href = nextUrl;
}
`,
      },
    ],
  },
  {
    id: 'FE-URL-01-REDIRECT-CLEAN',
    title: 'Relative-Path Validated Redirect (Clean Control)',
    category: 'Frontend',
    subcategory: 'Unsafe URL Handling',
    description: 'Validates redirect starts with "/" before navigation.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'FE-URL-01-REDIRECT-VULN',
    complexity: 'sanitizer_valid',
    scanMode: 'frontend',
    expectedFile: 'src/client/redirect.ts',
    expectedRuleIds: ['TAINT-OPEN-REDIRECT', 'FE-OPEN-REDIRECT'],
    expectedVulnFamilies: ['open-redirect'],
    expectedEvidence: 'if (nextUrl.startsWith("/")) window.location.href = nextUrl',
    files: [
      {
        path: 'src/client/redirect.ts',
        content: `export function followReturnUrl() {
  const params = new URLSearchParams(window.location.search);
  const nextUrl = params.get('next') || '/home';
  if (nextUrl.startsWith('/')) {
    window.location.href = nextUrl;
  }
}
`,
      },
    ],
  },
  {
    id: 'FE-STORAGE-01-VULN',
    title: 'Insecure Browser Storage of JWT Auth Token in localStorage',
    category: 'Frontend',
    subcategory: 'Insecure Browser Storage',
    description: 'Persists authentication JWT token in localStorage.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'FE-STORAGE-01-CLEAN',
    complexity: 'direct',
    scanMode: 'frontend',
    expectedFile: 'src/client/auth.ts',
    expectedLine: 2,
    expectedRuleIds: ['FE-TOKEN-WEBSTORAGE'],
    expectedVulnFamilies: ['token-in-webstorage'],
    expectedCwe: 'CWE-922',
    expectedSeverity: 'Medium',
    expectedEvidence: 'localStorage.setItem("auth_token", jwtToken)',
    files: [
      {
        path: 'src/client/auth.ts',
        content: `export function saveSession(jwtToken: string) {
  localStorage.setItem('auth_token', jwtToken);
}
`,
      },
    ],
  },
  {
    id: 'FE-STORAGE-01-CLEAN',
    title: 'Non-Sensitive UI Theme Preference in localStorage (Clean Control)',
    category: 'Frontend',
    subcategory: 'Insecure Browser Storage',
    description: 'Stores non-sensitive UI theme string in localStorage.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'FE-STORAGE-01-VULN',
    complexity: 'false_positive_control',
    scanMode: 'frontend',
    expectedFile: 'src/client/prefs.ts',
    expectedRuleIds: ['FE-TOKEN-WEBSTORAGE'],
    expectedVulnFamilies: ['token-in-webstorage'],
    expectedEvidence: 'localStorage.setItem("ui_theme", "dark")',
    files: [
      {
        path: 'src/client/prefs.ts',
        content: `export function saveTheme(theme: string) {
  localStorage.setItem('ui_theme', theme);
}
`,
      },
    ],
  },

  // =========================================================================
  // 3. AUTHENTICATION & AUTHORIZATION
  // =========================================================================
  {
    id: 'AUTH-JWT-01-VULN',
    title: 'JWT Validation Failure via Unverified jwt.decode()',
    category: 'Auth & Authz',
    subcategory: 'JWT Validation Failures',
    description: 'Trusts jwt.decode() payload without signature verification.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'AUTH-JWT-01-CLEAN',
    complexity: 'direct',
    expectedFile: 'server/middleware/auth.ts',
    expectedLine: 4,
    expectedRuleIds: ['BE-JWT-DECODE-UNVERIFIED'],
    expectedVulnFamilies: ['weak-jwt-verification'],
    expectedCwe: 'CWE-347',
    expectedSeverity: 'Critical',
    expectedEvidence: 'jwt.decode(token)',
    files: [
      {
        path: 'server/middleware/auth.ts',
        content: `import jwt from 'jsonwebtoken';
export function authenticate(req: any, _res: any, next: any) {
  const token = req.headers.authorization?.replace('Bearer ', '');
  req.user = jwt.decode(token);
  next();
}
`,
      },
    ],
  },
  {
    id: 'AUTH-JWT-01-CLEAN',
    title: 'Verified JWT Check via jwt.verify() (Clean Control)',
    category: 'Auth & Authz',
    subcategory: 'JWT Validation Failures',
    description: 'Verifies token signature and explicit algorithm list with jwt.verify().',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'AUTH-JWT-01-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'server/middleware/auth.ts',
    expectedRuleIds: ['BE-JWT-DECODE-UNVERIFIED'],
    expectedVulnFamilies: ['weak-jwt-verification'],
    expectedEvidence: 'jwt.verify(token, process.env.JWT_SECRET, { algorithms: ["HS256"] })',
    files: [
      {
        path: 'server/middleware/auth.ts',
        content: `import jwt from 'jsonwebtoken';
export function authenticate(req: any, _res: any, next: any) {
  const token = req.headers.authorization?.replace('Bearer ', '');
  req.user = jwt.verify(token, process.env.JWT_SECRET!, { algorithms: ['HS256'] });
  next();
}
`,
      },
    ],
  },
  {
    id: 'AUTH-IDOR-01-VULN',
    title: 'IDOR / Missing Ownership Check on Sensitive Record Route',
    category: 'Auth & Authz',
    subcategory: 'IDOR / Broken Authorization',
    description: 'Route fetches invoice by req.params.id without authentication middleware or req.user ownership check.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'AUTH-IDOR-01-CLEAN',
    complexity: 'direct',
    expectedFile: 'server/routes/invoices.ts',
    expectedLine: 3,
    expectedRuleIds: ['BE-BOLA-IDOR'],
    expectedVulnFamilies: ['bola-idor'],
    expectedCwe: 'CWE-639',
    expectedSeverity: 'High',
    expectedEvidence: 'router.get("/invoices/:id", ...)',
    files: [
      {
        path: 'server/routes/invoices.ts',
        content: `import express from 'express';
const router = express.Router();
router.get('/invoices/:id', async (req, res) => {
  const invoice = await Invoice.findById(req.params.id);
  res.json(invoice);
});
`,
      },
    ],
  },
  {
    id: 'AUTH-IDOR-01-CLEAN',
    title: 'Authenticated & Owner-Scoped Invoice Route (Clean Control)',
    category: 'Auth & Authz',
    subcategory: 'IDOR / Broken Authorization',
    description: 'Uses requireAuth middleware and scopes query to req.user.id.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'AUTH-IDOR-01-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'server/routes/invoices.ts',
    expectedRuleIds: ['BE-BOLA-IDOR'],
    expectedVulnFamilies: ['bola-idor'],
    expectedEvidence: 'requireAuth + ownerId: req.user.id',
    files: [
      {
        path: 'server/routes/invoices.ts',
        content: `import express from 'express';
const router = express.Router();
router.get('/invoices/:id', requireAuth, async (req, res) => {
  const invoice = await Invoice.findOne({ _id: String(req.params.id), ownerId: req.user.id });
  res.json(invoice);
});
`,
      },
    ],
  },
  {
    id: 'AUTH-HASH-01-VULN',
    title: 'Weak Password Hashing Using MD5',
    category: 'Auth & Authz',
    subcategory: 'Weak Credentials / Hashing',
    description: 'Hashes user password with crypto.createHash("md5").',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'AUTH-HASH-01-CLEAN',
    complexity: 'direct',
    expectedFile: 'server/auth/password.ts',
    expectedLine: 3,
    expectedRuleIds: ['BE-WEAK-HASH'],
    expectedVulnFamilies: ['weak-password-hash'],
    expectedCwe: 'CWE-916',
    expectedSeverity: 'Critical',
    expectedEvidence: 'crypto.createHash("md5").update(password)',
    files: [
      {
        path: 'server/auth/password.ts',
        content: `import crypto from 'crypto';
export function hashPassword(password: string) {
  return crypto.createHash('md5').update(password).digest('hex');
}
`,
      },
    ],
  },
  {
    id: 'AUTH-HASH-01-CLEAN',
    title: 'Adaptive Scrypt Password Hashing (Clean Control)',
    category: 'Auth & Authz',
    subcategory: 'Weak Credentials / Hashing',
    description: 'Uses crypto.scryptSync with random salt.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'AUTH-HASH-01-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'server/auth/password.ts',
    expectedRuleIds: ['BE-WEAK-HASH'],
    expectedVulnFamilies: ['weak-password-hash'],
    expectedEvidence: 'crypto.scryptSync(password, salt, 64)',
    files: [
      {
        path: 'server/auth/password.ts',
        content: `import crypto from 'crypto';
export function hashPassword(password: string) {
  const salt = crypto.randomBytes(16).toString('hex');
  return crypto.scryptSync(password, salt, 64).toString('hex');
}
`,
      },
    ],
  },
  {
    id: 'AUTH-SESSION-01-VULN',
    title: 'Weak Session Cookie Configuration (httpOnly: false, secure: false)',
    category: 'Auth & Authz',
    subcategory: 'Weak Session Handling',
    description: 'Issues session cookie with httpOnly: false and secure: false.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'AUTH-SESSION-01-CLEAN',
    complexity: 'direct',
    expectedFile: 'server/routes/session.ts',
    expectedLine: 4,
    expectedRuleIds: ['BE-INSECURE-COOKIE'],
    expectedVulnFamilies: ['insecure-cookie-flags'],
    expectedCwe: 'CWE-614',
    expectedSeverity: 'Medium',
    expectedEvidence: 'res.cookie("session_id", sid, { httpOnly: false, secure: false })',
    files: [
      {
        path: 'server/routes/session.ts',
        content: `import express from 'express';
const router = express.Router();
router.post('/signin', (_req, res) => {
  res.cookie('session_id', 'abc123', { httpOnly: false, secure: false });
  res.json({ ok: true });
});
`,
      },
    ],
  },
  {
    id: 'AUTH-SESSION-01-CLEAN',
    title: 'Hardened Session Cookie Configuration (Clean Control)',
    category: 'Auth & Authz',
    subcategory: 'Weak Session Handling',
    description: 'Sets httpOnly: true, secure: true, sameSite: "lax".',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'AUTH-SESSION-01-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'server/routes/session.ts',
    expectedRuleIds: ['BE-INSECURE-COOKIE'],
    expectedVulnFamilies: ['insecure-cookie-flags'],
    expectedEvidence: 'httpOnly: true, secure: true, sameSite: "lax"',
    files: [
      {
        path: 'server/routes/session.ts',
        content: `import express from 'express';
const router = express.Router();
router.post('/signin', (_req, res) => {
  res.cookie('session_id', 'abc123', { httpOnly: true, secure: true, sameSite: 'lax' });
  res.json({ ok: true });
});
`,
      },
    ],
  },

  // =========================================================================
  // 4. API & BACKEND VULNERABILITIES
  // =========================================================================
  {
    id: 'API-CSRF-01-VULN',
    title: 'Missing CSRF Protection on Cookie-Authenticated Express Mutation Routes',
    category: 'API & Backend',
    subcategory: 'CSRF',
    description: 'Express app uses express-session cookies with POST /transfer and no CSRF middleware.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'API-CSRF-01-CLEAN',
    complexity: 'direct',
    expectedFile: 'server/app.ts',
    expectedLine: 7,
    expectedRuleIds: ['BE-CSRF-MISSING'],
    expectedVulnFamilies: ['csrf-protection-missing'],
    expectedCwe: 'CWE-352',
    expectedSeverity: 'High',
    expectedEvidence: 'app.post("/transfer", ...)',
    files: [
      {
        path: 'server/app.ts',
        content: `import express from 'express';
import session from 'express-session';
import helmet from 'helmet';
const app = express();
app.use(helmet());
app.use(session({ secret: process.env.SESSION_SECRET!, cookie: { httpOnly: true, secure: true } }));
app.post('/transfer', (req, res) => {
  res.json({ ok: true });
});
`,
      },
    ],
  },
  {
    id: 'API-CSRF-01-CLEAN',
    title: 'Cookie-Authenticated Express App with CSRF Protection (Clean Control)',
    category: 'API & Backend',
    subcategory: 'CSRF',
    description: 'Mounts doubleCsrfProtection before POST routes and uses Helmet.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'API-CSRF-01-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'server/app.ts',
    expectedRuleIds: ['BE-CSRF-MISSING'],
    expectedVulnFamilies: ['csrf-protection-missing'],
    expectedEvidence: 'app.use(doubleCsrfProtection)',
    files: [
      {
        path: 'server/app.ts',
        content: `import express from 'express';
import session from 'express-session';
import helmet from 'helmet';
import { doubleCsrf } from 'csrf-csrf';
const app = express();
app.use(helmet());
app.use(session({ secret: process.env.SESSION_SECRET!, cookie: { httpOnly: true, secure: true } }));
const { doubleCsrfProtection } = doubleCsrf({ getSecret: () => process.env.CSRF_SECRET! });
app.use(doubleCsrfProtection);
app.post('/transfer', (req, res) => {
  res.json({ ok: true });
});
`,
      },
    ],
  },
  {
    id: 'API-SSRF-01-VULN',
    title: 'Server-Side Request Forgery (SSRF) via Untrusted fetch(req.body.webhookUrl)',
    category: 'API & Backend',
    subcategory: 'SSRF',
    description: 'Passes untrusted req.body.webhookUrl directly into server-side fetch() without host allowlist.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'API-SSRF-01-CLEAN',
    complexity: 'direct',
    expectedFile: 'server/routes/webhook.ts',
    expectedLine: 5,
    expectedRuleIds: ['TAINT-SSRF', 'BE-SSRF'],
    expectedVulnFamilies: ['ssrf'],
    expectedCwe: 'CWE-918',
    expectedSeverity: 'High',
    expectedEvidence: 'fetch(targetUrl)',
    files: [
      {
        path: 'server/routes/webhook.ts',
        content: `import express from 'express';
const router = express.Router();
router.post('/webhook', async (req, res) => {
  const targetUrl = req.body.webhookUrl;
  const upstream = await fetch(targetUrl);
  res.json({ status: upstream.status });
});
`,
      },
    ],
  },
  {
    id: 'API-SSRF-01-CLEAN',
    title: 'Allowlist-Guarded Outbound Fetch (Clean Control)',
    category: 'API & Backend',
    subcategory: 'SSRF',
    description: 'Validates parsed URL hostname against ALLOWED_HOSTS before calling fetch().',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'API-SSRF-01-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'server/routes/webhook.ts',
    expectedRuleIds: ['TAINT-SSRF', 'BE-SSRF'],
    expectedVulnFamilies: ['ssrf'],
    expectedEvidence: 'ALLOWED_HOSTS.includes(parsed.hostname)',
    files: [
      {
        path: 'server/routes/webhook.ts',
        content: `import express from 'express';
const ALLOWED_HOSTS = ['hooks.example.com'];
const router = express.Router();
router.post('/webhook', async (req, res) => {
  const targetUrl = req.body.webhookUrl;
  const parsed = new URL(targetUrl);
  if (!ALLOWED_HOSTS.includes(parsed.hostname)) return res.status(403).end();
  const upstream = await fetch(targetUrl);
  res.json({ status: upstream.status });
});
`,
      },
    ],
  },
  {
    id: 'API-PATH-01-VULN',
    title: 'Path Traversal via path.join(baseDir, req.query.file) into fs.readFileSync',
    category: 'API & Backend',
    subcategory: 'Path Traversal',
    description: 'User-controlled filename joined with base directory without canonical boundary validation.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'API-PATH-01-CLEAN',
    complexity: 'direct',
    expectedFile: 'server/routes/files.ts',
    expectedLine: 6,
    expectedRuleIds: ['TAINT-PATH-TRAVERSAL', 'BE-PATH-TRAVERSAL'],
    expectedVulnFamilies: ['path-traversal'],
    expectedCwe: 'CWE-22',
    expectedSeverity: 'High',
    expectedEvidence: 'fs.readFileSync(filePath, "utf8")',
    files: [
      {
        path: 'server/routes/files.ts',
        content: `import express from 'express';
import fs from 'fs';
import path from 'path';
const router = express.Router();
router.get('/download', (req, res) => {
  const filePath = path.join('/srv/uploads', String(req.query.file));
  res.send(fs.readFileSync(filePath, 'utf8'));
});
`,
      },
    ],
  },
  {
    id: 'API-PATH-01-CLEAN',
    title: 'Canonicalized & Separator-Bounded Path Check (Clean Control)',
    category: 'API & Backend',
    subcategory: 'Path Traversal',
    description: 'Resolves canonical path and enforces resolved.startsWith(baseDir + path.sep) before readFileSync.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'API-PATH-01-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'server/routes/files.ts',
    expectedRuleIds: ['TAINT-PATH-TRAVERSAL', 'BE-PATH-TRAVERSAL'],
    expectedVulnFamilies: ['path-traversal'],
    expectedEvidence: 'resolved.startsWith(baseDir + path.sep)',
    files: [
      {
        path: 'server/routes/files.ts',
        content: `import express from 'express';
import fs from 'fs';
import path from 'path';
const baseDir = path.resolve('/srv/uploads');
const router = express.Router();
router.get('/download', (req, res) => {
  const resolved = path.resolve(baseDir, String(req.query.file));
  if (!resolved.startsWith(baseDir + path.sep)) return res.status(403).end();
  res.send(fs.readFileSync(resolved, 'utf8'));
});
`,
      },
    ],
  },
  {
    id: 'API-UPLOAD-01-VULN',
    title: 'Unrestricted Multer File Upload Without limits or fileFilter',
    category: 'API & Backend',
    subcategory: 'Unsafe File Upload',
    description: 'Configures multer({ dest: "uploads/" }) without file size limits or MIME/extension filtering.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'API-UPLOAD-01-CLEAN',
    complexity: 'direct',
    expectedFile: 'server/routes/upload.ts',
    expectedLine: 3,
    expectedRuleIds: ['BE-UNRESTRICTED-UPLOAD'],
    expectedVulnFamilies: ['unrestricted-file-upload'],
    expectedCwe: 'CWE-434',
    expectedSeverity: 'High',
    expectedEvidence: 'multer({ dest: "uploads/" })',
    files: [
      {
        path: 'server/routes/upload.ts',
        content: `import express from 'express';
import multer from 'multer';
const upload = multer({ dest: 'uploads/' });
const router = express.Router();
router.post('/avatar', upload.single('file'), (_req, res) => res.json({ ok: true }));
`,
      },
    ],
  },
  {
    id: 'API-UPLOAD-01-CLEAN',
    title: 'Restricted Multer Upload with limits & fileFilter (Clean Control)',
    category: 'API & Backend',
    subcategory: 'Unsafe File Upload',
    description: 'Enforces fileSize limit and strict fileFilter callback.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'API-UPLOAD-01-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'server/routes/upload.ts',
    expectedRuleIds: ['BE-UNRESTRICTED-UPLOAD'],
    expectedVulnFamilies: ['unrestricted-file-upload'],
    expectedEvidence: 'limits: { fileSize: 2 * 1024 * 1024 }, fileFilter',
    files: [
      {
        path: 'server/routes/upload.ts',
        content: `import express from 'express';
import multer from 'multer';
const upload = multer({
  limits: { fileSize: 2 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => cb(null, file.mimetype === 'image/png'),
});
const router = express.Router();
router.post('/avatar', upload.single('file'), (_req, res) => res.json({ ok: true }));
`,
      },
    ],
  },
  {
    id: 'API-DESER-01-VULN',
    title: 'Insecure Deserialization via node-serialize.unserialize(req.body.data)',
    category: 'API & Backend',
    subcategory: 'Insecure Deserialization',
    description: 'Deserializes untrusted user payload using node-serialize.unserialize().',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    complexity: 'direct',
    expectedFile: 'server/routes/import.ts',
    expectedLine: 5,
    expectedRuleIds: ['TAINT-UNSAFE-DESERIALIZATION', 'BE-UNSAFE-DESERIALIZATION'],
    expectedVulnFamilies: ['unsafe-deserialization'],
    expectedCwe: 'CWE-502',
    expectedSeverity: 'Critical',
    expectedEvidence: 'serialize.unserialize(req.body.data)',
    files: [
      {
        path: 'server/routes/import.ts',
        content: `import express from 'express';
import serialize from 'node-serialize';
const router = express.Router();
router.post('/import', (req, res) => {
  const obj = serialize.unserialize(req.body.data);
  res.json(obj);
});
`,
      },
    ],
  },
  {
    id: 'API-HEADERS-01-VULN',
    title: 'Missing Security Headers in Express App (No Helmet / No CSP)',
    category: 'API & Backend',
    subcategory: 'Missing Security Headers',
    description: 'Express app registers routes without helmet() or security header middleware.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'API-HEADERS-01-CLEAN',
    complexity: 'direct',
    expectedFile: 'server/index.ts',
    expectedLine: 2,
    expectedRuleIds: ['BE-SEC-HEADERS-MISSING'],
    expectedVulnFamilies: ['missing-security-headers'],
    expectedCwe: 'CWE-693',
    expectedSeverity: 'Medium',
    expectedEvidence: 'const app = express()',
    files: [
      {
        path: 'server/index.ts',
        content: `import express from 'express';
const app = express();
app.get('/health', (_req, res) => res.json({ ok: true }));
`,
      },
    ],
  },
  {
    id: 'API-HEADERS-01-CLEAN',
    title: 'Express App Protected with Helmet (Clean Control)',
    category: 'API & Backend',
    subcategory: 'Missing Security Headers',
    description: 'Mounts app.use(helmet()) on Express initialization.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'API-HEADERS-01-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'server/index.ts',
    expectedRuleIds: ['BE-SEC-HEADERS-MISSING'],
    expectedVulnFamilies: ['missing-security-headers'],
    expectedEvidence: 'app.use(helmet())',
    files: [
      {
        path: 'server/index.ts',
        content: `import express from 'express';
import helmet from 'helmet';
const app = express();
app.use(helmet());
app.get('/health', (_req, res) => res.json({ ok: true }));
`,
      },
    ],
  },
  {
    id: 'API-CORS-01-VULN',
    title: 'Insecure CORS Policy: Wildcard Origin with credentials: true',
    category: 'API & Backend',
    subcategory: 'Insecure CORS',
    description: 'Configures cors({ origin: "*", credentials: true }).',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'API-CORS-01-CLEAN',
    complexity: 'direct',
    expectedFile: 'server/corsConfig.ts',
    expectedLine: 3,
    expectedRuleIds: ['BE-CORS-WILDCARD-CREDS'],
    expectedVulnFamilies: ['insecure-cors'],
    expectedCwe: 'CWE-942',
    expectedSeverity: 'High',
    expectedEvidence: 'cors({ origin: "*", credentials: true })',
    files: [
      {
        path: 'server/corsConfig.ts',
        content: `import cors from 'cors';
export const corsMiddleware = cors({ origin: '*', credentials: true });
`,
      },
    ],
  },
  {
    id: 'API-CORS-01-CLEAN',
    title: 'Explicit Origin Allowlist CORS Policy (Clean Control)',
    category: 'API & Backend',
    subcategory: 'Insecure CORS',
    description: 'Restricts CORS origin to explicit trusted frontend domain.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'API-CORS-01-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'server/corsConfig.ts',
    expectedRuleIds: ['BE-CORS-WILDCARD-CREDS'],
    expectedVulnFamilies: ['insecure-cors'],
    expectedEvidence: 'cors({ origin: "https://app.example.com", credentials: true })',
    files: [
      {
        path: 'server/corsConfig.ts',
        content: `import cors from 'cors';
export const corsMiddleware = cors({ origin: 'https://app.example.com', credentials: true });
`,
      },
    ],
  },
  {
    id: 'API-ERROR-01-VULN',
    title: 'Sensitive Information Disclosure via err.stack in HTTP Response',
    category: 'API & Backend',
    subcategory: 'Sensitive Information Disclosure',
    description: 'Returns err.stack directly in Express JSON response.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    complexity: 'direct',
    expectedFile: 'server/middleware/errorHandler.ts',
    expectedLine: 3,
    expectedRuleIds: ['BE-ERROR-EXPOSURE'],
    expectedVulnFamilies: ['raw-error-exposure'],
    expectedCwe: 'CWE-209',
    expectedSeverity: 'Medium',
    expectedEvidence: 'res.status(500).json({ error: err.message, stack: err.stack })',
    files: [
      {
        path: 'server/middleware/errorHandler.ts',
        content: `export function errorHandler(err: Error, _req: any, res: any, _next: any) {
  res.status(500).json({ error: err.message, stack: err.stack });
}
`,
      },
    ],
  },

  // =========================================================================
  // 5. DEPENDENCIES & SECRETS
  // =========================================================================
  {
    id: 'DEP-OSV-01-VULN',
    title: 'Known Vulnerable Dependency Resolved in package-lock.json (lodash 4.17.15)',
    category: 'Dependencies & Secrets',
    subcategory: 'Known Vulnerable Dependencies',
    description: 'package-lock.json pins lodash@4.17.15 which has known critical prototype pollution CVEs.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'DEP-OSV-01-CLEAN',
    complexity: 'config_manifest',
    expectedFile: 'package-lock.json',
    expectedRuleIds: ['OSV-OFFLINE-GHSA-p6mc-m468-83gw', 'OSV-GHSA-p6mc-m468-83gw'],
    expectedVulnFamilies: ['vulnerable-dep-lodash'],
    expectedSeverity: 'High',
    expectedEvidence: 'lodash@4.17.15',
    files: [
      {
        path: 'package.json',
        content: JSON.stringify({ name: 'vuln-dep-app', version: '1.0.0', dependencies: { lodash: '4.17.15' } }, null, 2),
      },
      {
        path: 'package-lock.json',
        content: JSON.stringify(
          {
            name: 'vuln-dep-app',
            version: '1.0.0',
            lockfileVersion: 3,
            packages: {
              '': { name: 'vuln-dep-app', version: '1.0.0', dependencies: { lodash: '4.17.15' } },
              'node_modules/lodash': { version: '4.17.15' },
            },
          },
          null,
          2,
        ),
      },
    ],
  },
  {
    id: 'DEP-OSV-01-CLEAN',
    title: 'Patched Dependency Resolved in package-lock.json (lodash 4.17.21 Clean Control)',
    category: 'Dependencies & Secrets',
    subcategory: 'Known Vulnerable Dependencies',
    description: 'package-lock.json pins patched lodash@4.17.21.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'DEP-OSV-01-VULN',
    complexity: 'config_manifest',
    expectedFile: 'package-lock.json',
    expectedRuleIds: ['OSV-OFFLINE-GHSA-p6mc-m468-83gw'],
    expectedVulnFamilies: ['vulnerable-dep-lodash'],
    expectedEvidence: 'lodash@4.17.21',
    files: [
      {
        path: 'package.json',
        content: JSON.stringify({ name: 'clean-dep-app', version: '1.0.0', dependencies: { lodash: '4.17.21' } }, null, 2),
      },
      {
        path: 'package-lock.json',
        content: JSON.stringify(
          {
            name: 'clean-dep-app',
            version: '1.0.0',
            lockfileVersion: 3,
            packages: {
              '': { name: 'clean-dep-app', version: '1.0.0', dependencies: { lodash: '4.17.21' } },
              'node_modules/lodash': { version: '4.17.21' },
            },
          },
          null,
          2,
        ),
      },
    ],
  },
  {
    id: 'SEC-KEY-01-VULN',
    title: 'Exposed Stripe Live Secret Key & AWS Key in Source',
    category: 'Dependencies & Secrets',
    subcategory: 'Exposed API Keys',
    description: 'Hardcodes synthetic live-format Stripe and AWS credentials in config file.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'SEC-KEY-01-CLEAN',
    complexity: 'direct',
    expectedFile: 'server/config/payments.ts',
    expectedLine: 2,
    expectedRuleIds: ['SEC-STRIPE-KEY', 'SEC-AWS-KEY'],
    expectedVulnFamilies: ['secret-sec-stripe-key', 'secret-sec-aws-key'],
    expectedCwe: 'CWE-798',
    expectedSeverity: 'Critical',
    expectedEvidence: 'sk_live_***',
    files: [
      {
        path: 'server/config/payments.ts',
        content: `export const PAYMENT_CONFIG = {
  stripeKey: 'sk_live_51TestSyntheticKeyForEvalLab999999',
  awsAccessKeyId: 'AKIAIOSFODNN7EXAMPLE',
};
`,
      },
    ],
  },
  {
    id: 'SEC-KEY-01-CLEAN',
    title: 'Environment-Variable Secrets & .env.example Placeholders (Clean Control)',
    category: 'Dependencies & Secrets',
    subcategory: 'Exposed API Keys',
    description: 'Reads keys from process.env and keeps only placeholders in .env.example.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'SEC-KEY-01-VULN',
    complexity: 'false_positive_control',
    expectedFile: 'server/config/payments.ts',
    expectedRuleIds: ['SEC-STRIPE-KEY', 'SEC-AWS-KEY', 'CFG-COMMITTED-ENV'],
    expectedVulnFamilies: ['secret-sec-stripe-key', 'secret-sec-aws-key', 'committed-env-file'],
    expectedEvidence: 'process.env.STRIPE_SECRET_KEY',
    files: [
      {
        path: 'server/config/payments.ts',
        content: `export const PAYMENT_CONFIG = {
  stripeKey: process.env.STRIPE_SECRET_KEY || '',
  awsAccessKeyId: process.env.AWS_ACCESS_KEY_ID || '',
};
`,
      },
      {
        path: '.env.example',
        content: `STRIPE_SECRET_KEY=CHANGE_ME
JWT_SECRET=MY_PLACEHOLDER_SECRET
`,
      },
    ],
  },
  {
    id: 'SEC-PRIVKEY-01-VULN',
    title: 'Committed RSA Private Key Material & Hardcoded DB Password',
    category: 'Dependencies & Secrets',
    subcategory: 'Private Keys & Hardcoded Passwords',
    description: 'Contains PEM private key header and PostgreSQL connection URI with embedded password.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    complexity: 'direct',
    expectedFile: 'server/config/secrets.ts',
    expectedLine: 2,
    expectedRuleIds: ['SEC-PRIVATE-KEY', 'SEC-DB-CONN'],
    expectedVulnFamilies: ['secret-sec-private-key', 'secret-sec-db-conn'],
    expectedCwe: 'CWE-321',
    expectedSeverity: 'Critical',
    expectedEvidence: 'BEGIN RSA PRIVATE KEY / postgres://',
    files: [
      {
        path: 'server/config/secrets.ts',
        content: `export const DB_URL = 'postgresql://admin:SuperSecretPass99@db.internal.local:5432/app';
export const SIGNING_KEY = \`-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA0syntheticEvalLabKeyOnlyDoNotUseInProd
-----END RSA PRIVATE KEY-----\`;
`,
      },
    ],
  },

  // =========================================================================
  // 6. BUSINESS & DATA SECURITY
  // =========================================================================
  {
    id: 'BIZ-PRICE-01-VULN',
    title: 'Client-Controlled Price / Role Trusted Directly from req.body',
    category: 'Business & Data',
    subcategory: 'Unsafe Transaction Flows / Privilege Escalation',
    description: 'Destructures sensitive financial/privilege fields (price, role, isAdmin) directly from req.body.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'BIZ-PRICE-01-CLEAN',
    complexity: 'destructuring',
    expectedFile: 'server/routes/checkout.ts',
    expectedLine: 4,
    expectedRuleIds: ['FS-CLIENT-TRUSTED-SENSITIVE-FIELDS', 'BE-MASS-ASSIGNMENT'],
    expectedVulnFamilies: ['client-controlled-sensitive-values', 'mass-assignment'],
    expectedCwe: 'CWE-472',
    expectedSeverity: 'High',
    expectedEvidence: 'const { price, discount, isAdmin } = req.body',
    files: [
      {
        path: 'server/routes/checkout.ts',
        content: `import express from 'express';
const router = express.Router();
router.post('/checkout', async (req, res) => {
  const { price, discount, isAdmin } = req.body;
  const order = await Order.create(req.body);
  res.json({ order, price, discount, isAdmin });
});
`,
      },
    ],
  },
  {
    id: 'BIZ-PRICE-01-CLEAN',
    title: 'Server-Calculated Order Total with Explicit Field Allowlist (Clean Control)',
    category: 'Business & Data',
    subcategory: 'Unsafe Transaction Flows / Privilege Escalation',
    description: 'Reads only itemId and quantity from req.body and computes price from server catalog.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'BIZ-PRICE-01-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'server/routes/checkout.ts',
    expectedRuleIds: ['FS-CLIENT-TRUSTED-SENSITIVE-FIELDS', 'BE-MASS-ASSIGNMENT'],
    expectedVulnFamilies: ['client-controlled-sensitive-values', 'mass-assignment'],
    expectedEvidence: 'const { itemId, quantity } = req.body',
    files: [
      {
        path: 'server/routes/checkout.ts',
        content: `import express from 'express';
const CATALOG_PRICE = 25;
const router = express.Router();
router.post('/checkout', async (req, res) => {
  const itemId = String(req.body.itemId || '');
  const quantity = Math.max(1, Number(req.body.quantity) || 1);
  const total = CATALOG_PRICE * quantity;
  res.json({ itemId, quantity, total });
});
`,
      },
    ],
  },
  {
    id: 'BIZ-DATA-01-VULN',
    title: 'Excessive Sensitive User Data Returned in API Response',
    category: 'Business & Data',
    subcategory: 'Excessive Data Access',
    description: 'Returns raw user records from User.find() directly via res.json() without projection.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    complexity: 'direct',
    expectedFile: 'server/routes/usersList.ts',
    expectedLine: 5,
    expectedRuleIds: ['BE-EXCESSIVE-USER-DATA'],
    expectedVulnFamilies: ['excessive-api-data'],
    expectedCwe: 'CWE-213',
    expectedSeverity: 'Medium',
    expectedEvidence: 'const users = await User.find(); res.json(users);',
    files: [
      {
        path: 'server/routes/usersList.ts',
        content: `import express from 'express';
import mongoose from 'mongoose';
const User = mongoose.model('User');
const router = express.Router();
router.get('/directory', async (_req, res) => {
  const users = await User.find();
  res.json(users);
});
`,
      },
    ],
  },

  // =========================================================================
  // 7. STAGE C REGRESSION GUARDS (REAL-WORLD BENCHMARK & FP FIXES)
  // =========================================================================
  {
    id: 'REG-REDIRECT-01-VULN',
    title: 'Express Backend Open Redirect via Destructured Query & res.redirect()',
    category: 'Frontend',
    subcategory: 'Unsafe URL Handling',
    description: 'Express route destructures { query } from Request and passes query.to directly into res.redirect().',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'REG-REDIRECT-01-CLEAN',
    complexity: 'destructuring',
    expectedFile: 'server/routes/redirect.ts',
    expectedLine: 5,
    expectedRuleIds: ['TAINT-OPEN-REDIRECT'],
    expectedVulnFamilies: ['open-redirect'],
    expectedCwe: 'CWE-601',
    expectedSeverity: 'Medium',
    expectedEvidence: 'res.redirect(toUrl)',
    files: [
      {
        path: 'server/routes/redirect.ts',
        content: `import type { Request, Response } from 'express';
export function performRedirect() {
  return ({ query }: Request, res: Response) => {
    const toUrl = String(query.to || '');
    return res.redirect(toUrl);
  };
}
`,
      },
    ],
  },
  {
    id: 'REG-REDIRECT-01-CLEAN',
    title: 'Express Backend Redirect Guarded to Safe Relative Path (Clean Control)',
    category: 'Frontend',
    subcategory: 'Unsafe URL Handling',
    description: 'Validates redirect starts with single / and not // before calling res.redirect().',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'REG-REDIRECT-01-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'server/routes/redirect.ts',
    expectedRuleIds: ['TAINT-OPEN-REDIRECT'],
    expectedVulnFamilies: ['open-redirect'],
    expectedEvidence: 'if (!toUrl.startsWith("/") || toUrl.startsWith("//")) return res.status(400).end()',
    files: [
      {
        path: 'server/routes/redirect.ts',
        content: `import type { Request, Response } from 'express';
export function performRedirect() {
  return ({ query }: Request, res: Response) => {
    const toUrl = String(query.to || '');
    if (!toUrl.startsWith('/') || toUrl.startsWith('//')) {
      return res.status(400).end();
    }
    return res.redirect(toUrl);
  };
}
`,
      },
    ],
  },
  {
    id: 'REG-SSRF-NEEDLE-01-VULN',
    title: 'SSRF via needle.get() HTTP Client in Express Route',
    category: 'API & Backend',
    subcategory: 'SSRF',
    description: 'Calls needle.get() with URL concatenated from req.query.url and req.query.symbol.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    complexity: 'direct',
    expectedFile: 'server/routes/research.ts',
    expectedLine: 6,
    expectedRuleIds: ['TAINT-SSRF'],
    expectedVulnFamilies: ['ssrf'],
    expectedCwe: 'CWE-918',
    expectedSeverity: 'High',
    expectedEvidence: 'needle.get(targetUrl, ...)',
    files: [
      {
        path: 'server/routes/research.ts',
        content: `import express from 'express';
import needle from 'needle';
const router = express.Router();
router.get('/research', (req, res) => {
  const targetUrl = req.query.url + String(req.query.symbol || '');
  needle.get(targetUrl, (_err, resp) => res.json({ status: resp?.statusCode }));
});
`,
      },
    ],
  },
  {
    id: 'REG-JWS-DECODE-01-VULN',
    title: 'Unverified Token Payload Trusted via jws.decode()',
    category: 'Auth & Authz',
    subcategory: 'JWT Validation Failures',
    description: 'Uses jws.decode(token) to read token claims without signature verification.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    complexity: 'direct',
    expectedFile: 'server/lib/insecurity.ts',
    expectedLine: 3,
    expectedRuleIds: ['BE-JWT-DECODE-UNVERIFIED'],
    expectedVulnFamilies: ['weak-jwt-verification'],
    expectedCwe: 'CWE-347',
    expectedSeverity: 'Critical',
    expectedEvidence: 'jws.decode(token)',
    files: [
      {
        path: 'server/lib/insecurity.ts',
        content: `import jws from 'jws';
export function readClaims(token: string) {
  return jws.decode(token)?.payload;
}
`,
      },
    ],
  },
  {
    id: 'REG-XSS-REFLECTED-01-CLEAN',
    title: 'Express JSON / Sanitized HTML Response (Reflected XSS Clean Control)',
    category: 'Frontend',
    subcategory: 'Reflected XSS',
    description: 'Returns untrusted input via res.json() and DOMPurify-sanitized HTML via res.send().',
    supportStatus: 'supported',
    expectedResult: 'clean',
    complexity: 'false_positive_control',
    expectedFile: 'server/routes/echoSafe.ts',
    expectedRuleIds: ['TAINT-REFLECTED-XSS', 'TAINT-DOM-XSS'],
    expectedVulnFamilies: ['reflected-xss', 'dom-xss'],
    expectedEvidence: 'res.json({ q }) and DOMPurify.sanitize(q)',
    files: [
      {
        path: 'server/routes/echoSafe.ts',
        content: `import express from 'express';
import DOMPurify from 'dompurify';
const router = express.Router();
router.get('/echo-json', (req, res) => {
  const q = String(req.query.q || '');
  res.json({ query: q });
});
router.get('/echo-html', (req, res) => {
  const safe = DOMPurify.sanitize(String(req.query.q || ''));
  res.send(\`<p>\${safe}</p>\`);
});
`,
      },
    ],
  },
  {
    id: 'REG-NOSQL-ORM-FP-01-CLEAN',
    title: 'Sequelize Parameterized SQL ORM findOne({ where }) (NoSQL FP Control)',
    category: 'Injection',
    subcategory: 'NoSQL Injection',
    description: 'Sequelize UserModel.findOne({ where: { email: req.body.email } }) must not trigger NoSQL injection.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    complexity: 'false_positive_control',
    expectedFile: 'server/routes/sequelizeUser.ts',
    expectedRuleIds: ['TAINT-NOSQL-INJECTION', 'BE-NOSQL-INJECTION'],
    expectedVulnFamilies: ['nosql-injection'],
    expectedEvidence: 'UserModel.findOne({ where: { email } })',
    files: [
      {
        path: 'server/routes/sequelizeUser.ts',
        content: `import express from 'express';
import { UserModel } from '../models/user';
const router = express.Router();
router.post('/lookup', async (req, res) => {
  const email = req.body.email;
  const user = await UserModel.findOne({ where: { email } });
  res.json({ found: Boolean(user) });
});
`,
      },
    ],
  },
  {
    id: 'REG-DOC-SECRET-FP-01-CLEAN',
    title: 'Markdown README Example Database URI (Secret FP Control)',
    category: 'Dependencies & Secrets',
    subcategory: 'Exposed API Keys',
    description: 'Example mongodb:// URI inside README.md documentation must not raise Critical SEC-DB-CONN.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    complexity: 'false_positive_control',
    expectedFile: 'README.md',
    expectedRuleIds: ['SEC-DB-CONN', 'SEC-JWT-LITERAL'],
    expectedVulnFamilies: ['secret-sec-db-conn', 'secret-sec-jwt-literal'],
    expectedEvidence: 'README.md example URI',
    files: [
      {
        path: 'README.md',
        content: `# Local Setup

Set your local development database URI:

\`\`\`bash
MONGODB_URI=mongodb://appuser:localpass123@localhost:27017/demo
JWT_SECRET="example_docs_only_secret_12345"
\`\`\`
`,
      },
    ],
  },

  // =========================================================================
  // 8. PHASE 6 — CROSS-FILE POSITIVE & NEGATIVE ADVERSARIAL FIXTURES (XF-*)
  //    (Included in synthetic-v2 only; frozen synthetic-v1 remains untouched)
  // =========================================================================
  {
    id: 'XF-DAO-NOSQL-01-VULN',
    title: 'Cross-File NoSQL Injection via CommonJS Constructor DAO Instance',
    category: 'Injection',
    subcategory: 'NoSQL Injection',
    description: 'Route registers handler via new AuthHandler(db), which instantiates new AccountDAO(db) and forwards req.body.username into MongoDB findOne().',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'XF-SANITIZED-CROSSFILE-01-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'app/data/account-dao.js',
    expectedLine: 5,
    expectedRuleIds: ['TAINT-NOSQL-INJECTION'],
    expectedVulnFamilies: ['nosql-injection'],
    expectedCwe: 'CWE-943',
    expectedSeverity: 'Critical',
    expectedEvidence: 'accountsCol.findOne({ username: userName }, cb)',
    files: [
      {
        path: 'app/routes/index.js',
        content: `const AuthHandler = require('./auth');
module.exports = (app, db) => {
  const authHandler = new AuthHandler(db);
  app.post('/signin', authHandler.handleSignin);
};
`,
      },
      {
        path: 'app/routes/auth.js',
        content: `const AccountDAO = require('../data/account-dao').AccountDAO;
function AuthHandler(db) {
  const accountDAO = new AccountDAO(db);
  this.handleSignin = (req, res) => {
    const { username, password } = req.body;
    accountDAO.verifyAccount(username, password, (err, doc) => {
      if (err) return res.status(500).end();
      return res.json({ ok: Boolean(doc) });
    });
  };
}
module.exports = AuthHandler;
`,
      },
      {
        path: 'app/data/account-dao.js',
        content: `function AccountDAO(db) {
  const accountsCol = db.collection('accounts');
  this.verifyAccount = (userName, password, cb) => {
    accountsCol.findOne({ username: userName }, cb);
  };
}
module.exports = { AccountDAO };
`,
      },
    ],
  },
  {
    id: 'XF-CHAIN-SQLI-01-VULN',
    title: 'Cross-File 3-Hop SQL Injection (Route -> Controller -> Service -> Repository)',
    category: 'Injection',
    subcategory: 'SQL Injection',
    description: 'Untrusted req.query.status traverses four files across controller, service, and repository into a raw SQL template.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    complexity: 'cross_file',
    expectedFile: 'server/repos/invoiceRepo.ts',
    expectedLine: 4,
    expectedRuleIds: ['TAINT-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedCwe: 'CWE-89',
    expectedSeverity: 'Critical',
    expectedEvidence: 'db.query(`SELECT * FROM invoices WHERE status = \'${status}\'`)',
    files: [
      {
        path: 'server/routes/invoices.ts',
        content: `import express from 'express';
import { listInvoices } from '../controllers/invoiceController';
const router = express.Router();
router.get('/invoices', listInvoices);
export default router;
`,
      },
      {
        path: 'server/controllers/invoiceController.ts',
        content: `import type { Request, Response } from 'express';
import { InvoiceService } from '../services/invoiceService';
const svc = new InvoiceService();
export async function listInvoices(req: Request, res: Response) {
  const rows = await svc.findByStatus(req.query.status);
  res.json(rows);
}
`,
      },
      {
        path: 'server/services/invoiceService.ts',
        content: `import { fetchInvoicesByStatus } from '../repos/invoiceRepo';
export class InvoiceService {
  async findByStatus(status: unknown) {
    return fetchInvoicesByStatus(status);
  }
}
`,
      },
      {
        path: 'server/repos/invoiceRepo.ts',
        content: `declare const db: { query: (sql: string) => Promise<unknown[]> };
export async function fetchInvoicesByStatus(status: unknown) {
  return db.query(\`SELECT * FROM invoices WHERE status = '\${status}'\`);
}
`,
      },
    ],
  },
  {
    id: 'XF-IMPORT-SOURCE-01-VULN',
    title: 'Cross-File Imported Helper Returning Untrusted Source into Shell Sink',
    category: 'Injection',
    subcategory: 'OS Command Injection',
    description: 'Route invokes an imported request-parser helper returning attacker-controlled data, which flows into child_process.exec().',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    complexity: 'cross_file',
    expectedFile: 'server/routes/ping.ts',
    expectedLine: 6,
    expectedRuleIds: ['TAINT-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedCwe: 'CWE-78',
    expectedSeverity: 'Critical',
    expectedEvidence: 'exec(`ping -c 1 ${host}`)',
    files: [
      {
        path: 'server/utils/requestInput.ts',
        content: `export function extractTargetHost(incomingReq: any): string {
  return incomingReq.query.host;
}
`,
      },
      {
        path: 'server/routes/ping.ts',
        content: `import express from 'express';
import { exec } from 'child_process';
import { extractTargetHost } from '../utils/requestInput';
const router = express.Router();
router.get('/diag/ping', (req, res) => {
  const host = extractTargetHost(req);
  exec(\`ping -c 1 \${host}\`, (_err, stdout) => res.send(stdout));
});
`,
      },
    ],
  },
  {
    id: 'XF-DESTRUCTURE-01-VULN',
    title: 'Cross-File Destructured Request Fields Reaching Path Traversal Sink via Re-Export',
    category: 'API & Backend',
    subcategory: 'Path Traversal',
    description: 'Destructured { filename } from req.params crosses a barrel re-export into path.join() + fs.readFileSync() without boundary check.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    complexity: 'cross_file',
    expectedFile: 'server/storage/reader.ts',
    expectedLine: 6,
    expectedRuleIds: ['TAINT-PATH-TRAVERSAL'],
    expectedVulnFamilies: ['path-traversal'],
    expectedCwe: 'CWE-22',
    expectedSeverity: 'High',
    expectedEvidence: 'fs.readFileSync(fullPath)',
    files: [
      {
        path: 'server/storage/reader.ts',
        content: `import fs from 'fs';
import path from 'path';
const ROOT = '/srv/exports';
export function readExport({ filename }: { filename: string }) {
  const fullPath = path.join(ROOT, filename);
  return fs.readFileSync(fullPath, 'utf8');
}
`,
      },
      {
        path: 'server/storage/index.ts',
        content: `export { readExport } from './reader';
`,
      },
      {
        path: 'server/routes/exports.ts',
        content: `import express from 'express';
import { readExport } from '../storage';
const router = express.Router();
router.get('/exports/:filename', (req, res) => {
  const { filename } = req.params;
  res.send(readExport({ filename }));
});
`,
      },
    ],
  },
  {
    id: 'XF-IDOR-CROSSFILE-01-VULN',
    title: 'Cross-File BOLA / IDOR Across Route, Auth-Only Middleware, Handler, and DAO',
    category: 'Auth & Authz',
    subcategory: 'BOLA / IDOR',
    description: 'Authenticated route /statements/:accountId checks login status in session middleware but forwards req.params.accountId directly to StatementDAO without ownership check.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'XF-IDOR-OWNERSHIP-OTHERFILE-01-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'server/routes/statements.js',
    expectedLine: 5,
    expectedRuleIds: ['BE-BOLA-IDOR'],
    expectedVulnFamilies: ['bola-idor'],
    expectedCwe: 'CWE-639',
    expectedSeverity: 'High',
    expectedEvidence: 'const { accountId } = req.params',
    files: [
      {
        path: 'server/routes/index.js',
        content: `const SessionMiddleware = require('./sessionMw');
const StatementsHandler = require('./statements');
module.exports = (app, db) => {
  const sessionMw = new SessionMiddleware();
  const statementsHandler = new StatementsHandler(db);
  const requireLogin = sessionMw.isLoggedIn;
  app.get('/statements/:accountId', requireLogin, statementsHandler.viewStatements);
};
`,
      },
      {
        path: 'server/routes/sessionMw.js',
        content: `function SessionMiddleware() {
  this.isLoggedIn = (req, res, next) => {
    if (req.session && req.session.userId) return next();
    return res.status(401).end();
  };
}
module.exports = SessionMiddleware;
`,
      },
      {
        path: 'server/routes/statements.js',
        content: `const StatementDAO = require('../data/statement-dao').StatementDAO;
function StatementsHandler(db) {
  const dao = new StatementDAO(db);
  this.viewStatements = (req, res) => {
    const { accountId } = req.params;
    dao.getByAccount(accountId, (err, rows) => {
      if (err) return res.status(500).end();
      return res.json(rows);
    });
  };
}
module.exports = StatementsHandler;
`,
      },
      {
        path: 'server/data/statement-dao.js',
        content: `function StatementDAO(db) {
  const statementsCol = db.collection('statements');
  this.getByAccount = (accountId, cb) => {
    statementsCol.find({ accountId: parseInt(accountId, 10) }).toArray(cb);
  };
}
module.exports = { StatementDAO };
`,
      },
    ],
  },
  {
    id: 'XF-HELPER-QUERY-01-VULN',
    title: 'Cross-File MongoDB $where Query Constructed in Imported Helper Module',
    category: 'Injection',
    subcategory: 'NoSQL Injection',
    description: 'Route passes req.query.minBalance to an imported query builder returning a $where filter object executed by MongoDB find().',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    complexity: 'cross_file',
    expectedFile: 'server/routes/ledger.ts',
    expectedLine: 8,
    expectedRuleIds: ['TAINT-NOSQL-INJECTION'],
    expectedVulnFamilies: ['nosql-injection'],
    expectedCwe: 'CWE-943',
    expectedSeverity: 'Critical',
    expectedEvidence: 'ledgerCol.find(filter)',
    files: [
      {
        path: 'server/query/ledgerFilter.ts',
        content: `export function buildThresholdFilter(minBalance: unknown) {
  return { $where: \`this.balance > \${minBalance}\` };
}
`,
      },
      {
        path: 'server/routes/ledger.ts',
        content: `import express from 'express';
import { buildThresholdFilter } from '../query/ledgerFilter';
declare const db: { collection: (name: string) => { find: (q: any) => Promise<any[]> } };
const router = express.Router();
router.get('/ledger', async (req, res) => {
  const ledgerCol = db.collection('ledger');
  const filter = buildThresholdFilter(req.query.minBalance);
  const rows = await ledgerCol.find(filter);
  res.json(rows);
});
`,
      },
    ],
  },
  {
    id: 'XF-ALIAS-TS-01-VULN',
    title: 'Cross-File TypeScript tsconfig.json Path Alias (@services/*) to SQL Sink',
    category: 'Injection',
    subcategory: 'SQL Injection',
    description: 'Express route imports a service using a tsconfig.json @services/* alias; untrusted req.body.code flows into raw SQL.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    complexity: 'cross_file',
    expectedFile: 'src/services/couponService.ts',
    expectedLine: 3,
    expectedRuleIds: ['TAINT-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedCwe: 'CWE-89',
    expectedSeverity: 'Critical',
    expectedEvidence: 'pool.query(`SELECT * FROM coupons WHERE code = \'${code}\'`)',
    files: [
      {
        path: 'tsconfig.json',
        content: `{
  "compilerOptions": {
    "baseUrl": ".",
    "paths": {
      "@services/*": ["src/services/*"]
    }
  }
}
`,
      },
      {
        path: 'src/services/couponService.ts',
        content: `declare const pool: { query: (sql: string) => Promise<any> };
export async function lookupCoupon(code: string) {
  return pool.query(\`SELECT * FROM coupons WHERE code = '\${code}'\`);
}
`,
      },
      {
        path: 'src/routes/coupons.ts',
        content: `import express from 'express';
import { lookupCoupon } from '@services/couponService';
const router = express.Router();
router.post('/coupons/check', async (req, res) => {
  const coupon = await lookupCoupon(req.body.code);
  res.json(coupon);
});
`,
      },
    ],
  },

  // ── Cross-File Negative Controls (Must Produce ZERO False Positives) ──────
  {
    id: 'XF-IDOR-OWNERSHIP-OTHERFILE-01-CLEAN',
    title: 'Cross-File Route Protected by Separate Ownership Guard Middleware (Clean Control)',
    category: 'Auth & Authz',
    subcategory: 'BOLA / IDOR',
    description: 'Ownership validation (req.params.accountId !== req.session.userId) is enforced in a separate authorization middleware module.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'XF-IDOR-CROSSFILE-01-VULN',
    complexity: 'cross_file',
    expectedFile: 'server/routes/statements.js',
    expectedRuleIds: ['BE-BOLA-IDOR'],
    expectedVulnFamilies: ['bola-idor'],
    expectedEvidence: 'if (String(req.params.accountId) !== String(req.session.userId)) return res.status(403).end()',
    files: [
      {
        path: 'server/routes/index.js',
        content: `const { requireAccountOwner } = require('../middleware/ownership');
const StatementsHandler = require('./statements');
module.exports = (app, db) => {
  const statementsHandler = new StatementsHandler(db);
  app.get('/statements/:accountId', requireAccountOwner, statementsHandler.viewStatements);
};
`,
      },
      {
        path: 'server/middleware/ownership.js',
        content: `function requireAccountOwner(req, res, next) {
  if (!req.session || !req.session.userId) return res.status(401).end();
  if (String(req.params.accountId) !== String(req.session.userId)) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  return next();
}
module.exports = { requireAccountOwner };
`,
      },
      {
        path: 'server/routes/statements.js',
        content: `const StatementDAO = require('../data/statement-dao').StatementDAO;
function StatementsHandler(db) {
  const dao = new StatementDAO(db);
  this.viewStatements = (req, res) => {
    const { accountId } = req.params;
    dao.getByAccount(accountId, (_err, rows) => res.json(rows));
  };
}
module.exports = StatementsHandler;
`,
      },
      {
        path: 'server/data/statement-dao.js',
        content: `function StatementDAO(db) {
  const statementsCol = db.collection('statements');
  this.getByAccount = (accountId, cb) => {
    statementsCol.find({ accountId: parseInt(accountId, 10) }).toArray(cb);
  };
}
module.exports = { StatementDAO };
`,
      },
    ],
  },
  {
    id: 'XF-SQL-ORM-CROSSFILE-01-CLEAN',
    title: 'Cross-File TypeORM / Sequelize { where } Lookup (NoSQL FP Control)',
    category: 'Injection',
    subcategory: 'NoSQL Injection',
    description: 'Route forwards req.body.email across modules into a TypeORM repository findOne({ where: { email } }) call — must not trigger NoSQL injection.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    complexity: 'false_positive_control',
    expectedFile: 'server/repos/customerRepo.ts',
    expectedRuleIds: ['TAINT-NOSQL-INJECTION', 'BE-NOSQL-INJECTION'],
    expectedVulnFamilies: ['nosql-injection'],
    expectedEvidence: 'repo.findOne({ where: { email } })',
    files: [
      {
        path: 'server/repos/customerRepo.ts',
        content: `import { getRepository } from 'typeorm';
export async function findCustomerByEmail(email: string) {
  const repo = getRepository('Customer');
  return repo.findOne({ where: { email } });
}
`,
      },
      {
        path: 'server/routes/customers.ts',
        content: `import express from 'express';
import { findCustomerByEmail } from '../repos/customerRepo';
const router = express.Router();
router.post('/customers/lookup', async (req, res) => {
  const customer = await findCustomerByEmail(req.body.email);
  res.json(customer);
});
`,
      },
    ],
  },
  {
    id: 'XF-SANITIZED-CROSSFILE-01-CLEAN',
    title: 'Cross-File Scalar Coercion Before MongoDB DAO Sink (Clean Control)',
    category: 'Injection',
    subcategory: 'NoSQL Injection',
    description: 'Route validates and coerces req.body.username with String() before passing it across modules to AccountDAO.findOne().',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'XF-DAO-NOSQL-01-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'app/data/account-dao.js',
    expectedRuleIds: ['TAINT-NOSQL-INJECTION', 'BE-NOSQL-INJECTION'],
    expectedVulnFamilies: ['nosql-injection'],
    expectedEvidence: 'String(req.body.username)',
    files: [
      {
        path: 'app/routes/auth.js',
        content: `const AccountDAO = require('../data/account-dao').AccountDAO;
function AuthHandler(db) {
  const accountDAO = new AccountDAO(db);
  this.handleSignin = (req, res) => {
    if (typeof req.body.username !== 'string') return res.status(400).end();
    const safeUser = String(req.body.username);
    accountDAO.verifyAccount(safeUser, (_err, doc) => res.json({ ok: Boolean(doc) }));
  };
}
module.exports = AuthHandler;
`,
      },
      {
        path: 'app/data/account-dao.js',
        content: `function AccountDAO(db) {
  const accountsCol = db.collection('accounts');
  this.verifyAccount = (userName, cb) => {
    accountsCol.findOne({ username: userName }, cb);
  };
}
module.exports = { AccountDAO };
`,
      },
    ],
  },
  {
    id: 'XF-DEAD-UNREACHABLE-01-CLEAN',
    title: 'Cross-File Unreachable Dead Helper Function (Clean Control)',
    category: 'Injection',
    subcategory: 'SQL Injection',
    description: 'Exported helper constructs SQL from its parameter, but no route or caller ever passes untrusted input to it.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    complexity: 'false_positive_control',
    expectedFile: 'server/repos/legacyRepo.ts',
    expectedRuleIds: ['TAINT-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedEvidence: 'Unreachable helper never called with request input',
    files: [
      {
        path: 'server/repos/legacyRepo.ts',
        content: `declare const db: { query: (sql: string, params?: unknown[]) => Promise<unknown[]> };
export async function legacyRawSearch(term: string) {
  return db.query(\`SELECT * FROM archive WHERE tag = '\${term}'\`);
}
export async function safeActiveSearch(term: string) {
  return db.query('SELECT * FROM active WHERE tag = $1', [term]);
}
`,
      },
      {
        path: 'server/routes/search.ts',
        content: `import express from 'express';
import { safeActiveSearch } from '../repos/legacyRepo';
const router = express.Router();
router.get('/search', async (req, res) => {
  const rows = await safeActiveSearch(String(req.query.q || ''));
  res.json(rows);
});
`,
      },
    ],
  },
  {
    id: 'XF-UNRELATED-DATA-01-CLEAN',
    title: 'Cross-File Route Reading Untrusted Body While DAO Uses Constant Only (Clean Control)',
    category: 'Injection',
    subcategory: 'NoSQL Injection',
    description: 'Handler reads req.body.note for logging, but passes only a hardcoded string literal to the cross-file MongoDB DAO.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    complexity: 'false_positive_control',
    expectedFile: 'server/data/statusDao.js',
    expectedRuleIds: ['TAINT-NOSQL-INJECTION'],
    expectedVulnFamilies: ['nosql-injection'],
    expectedEvidence: 'statusCol.findOne({ key: "system-banner" })',
    files: [
      {
        path: 'server/data/statusDao.js',
        content: `function StatusDAO(db) {
  const statusCol = db.collection('status');
  this.getBanner = (key, cb) => {
    statusCol.findOne({ key }, cb);
  };
}
module.exports = { StatusDAO };
`,
      },
      {
        path: 'server/routes/status.js',
        content: `const StatusDAO = require('../data/statusDao').StatusDAO;
function StatusHandler(db) {
  const dao = new StatusDAO(db);
  this.getStatus = (req, res) => {
    const note = req.body.note;
    if (note && note.length > 500) return res.status(400).end();
    dao.getBanner('system-banner', (_err, banner) => res.json({ banner }));
  };
}
module.exports = StatusHandler;
`,
      },
    ],
  },
  {
    id: 'XF-DYNAMIC-UNRESOLVED-01-CLEAN',
    title: 'Cross-File Dynamic Dispatch & Missing Local Import Graceful Handling (Clean Control)',
    category: 'Injection',
    subcategory: 'SQL Injection',
    description: 'Uses dynamic computed dispatch handlers[action](req.body.x) and an unresolved local import without crashing or emitting fabricated SQLi.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    complexity: 'false_positive_control',
    expectedFile: 'server/routes/dynamic.ts',
    expectedRuleIds: ['TAINT-SQL-INJECTION', 'TAINT-CMD-INJECTION'],
    expectedVulnFamilies: ['sql-injection', 'command-injection'],
    expectedEvidence: 'handlers[action](req.body.payload)',
    files: [
      {
        path: 'server/routes/dynamic.ts',
        content: `import express from 'express';
import { externalPlugin } from './nonexistent-plugin';
const handlers: Record<string, (v: unknown) => unknown> = {
  echo: (v) => ({ ok: Boolean(v) }),
};
const router = express.Router();
router.post('/dispatch/:action', (req, res) => {
  const fn = handlers[req.params.action];
  const out = fn ? fn(req.body.payload) : externalPlugin?.(req.body.payload);
  res.json({ out });
});
`,
      },
    ],
  },
  {
    id: 'XF-IDOR-OWN-SESSION-01-CLEAN',
    title: 'Cross-File Own-Object Access Scoped by req.session.userId in DAO (Clean Control)',
    category: 'Auth & Authz',
    subcategory: 'BOLA / IDOR',
    description: 'Route passes both req.params.orderId and authenticated req.session.userId to OrderDAO, which scopes the DB lookup by ownerId.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    complexity: 'cross_file',
    expectedFile: 'server/routes/orders.js',
    expectedRuleIds: ['BE-BOLA-IDOR'],
    expectedVulnFamilies: ['bola-idor'],
    expectedEvidence: 'ordersCol.findOne({ _id: orderId, ownerId: sessionUserId })',
    files: [
      {
        path: 'server/routes/index.js',
        content: `const OrdersHandler = require('./orders');
module.exports = (app, db) => {
  const ordersHandler = new OrdersHandler(db);
  const requireAuth = (req, res, next) => (req.session?.userId ? next() : res.status(401).end());
  app.get('/orders/:orderId', requireAuth, ordersHandler.getOrder);
};
`,
      },
      {
        path: 'server/routes/orders.js',
        content: `const OrderDAO = require('../data/order-dao').OrderDAO;
function OrdersHandler(db) {
  const dao = new OrderDAO(db);
  this.getOrder = (req, res) => {
    const { orderId } = req.params;
    const currentUserId = req.session.userId;
    dao.findOwnedOrder(orderId, currentUserId, (_err, order) => {
      if (!order) return res.status(404).end();
      return res.json(order);
    });
  };
}
module.exports = OrdersHandler;
`,
      },
      {
        path: 'server/data/order-dao.js',
        content: `function OrderDAO(db) {
  const ordersCol = db.collection('orders');
  this.findOwnedOrder = (orderId, ownerId, cb) => {
    ordersCol.findOne({ _id: orderId, ownerId }, cb);
  };
}
module.exports = { OrderDAO };
`,
      },
    ],
  },
];

export function getFixturesByCategory(category?: string): SyntheticFixtureCase[] {
  if (!category) return SYNTHETIC_CORPUS;
  const norm = category.trim().toLowerCase();
  return SYNTHETIC_CORPUS.filter(
    (f) =>
      f.category.toLowerCase().includes(norm) ||
      f.subcategory.toLowerCase().includes(norm) ||
      f.id.toLowerCase().includes(norm),
  );
}
