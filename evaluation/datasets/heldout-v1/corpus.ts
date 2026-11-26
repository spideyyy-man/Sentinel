import type { SyntheticFixtureCase } from '../../types';

/**
 * GENUINE INDEPENDENT HELD-OUT EVALUATION CORPUS (heldout-v1)
 *
 * GOVERNANCE RULE (STRICT):
 * - Designed from first-principles real-world JS/TS application patterns BEFORE Phase 6
 *   cross-file scanner tuning.
 * - NEVER inspect failures on heldout-v1 to tune detection rules while continuing to
 *   report heldout-v1 as an independent held-out score.
 * - If any rule is later tuned using insights from heldout-v1, reclassify heldout-v1 as
 *   development data and create heldout-v2.
 */
export const HELDOUT_V1_CORPUS: SyntheticFixtureCase[] = [
  // 1. Multi-file SQL Injection across route -> controller -> service
  {
    id: 'HO-01-SQLI-VULN',
    title: 'Multi-File SQL Injection Across Route, Controller, and Report Service',
    category: 'Injection',
    subcategory: 'SQL Injection',
    description: 'Request query parameter flows through route -> controller -> imported service into raw SQL template interpolation.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO-01-SQLI-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'src/services/reportQuery.ts',
    expectedRuleIds: ['TAINT-SQL-INJECTION', 'BE-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedCwe: 'CWE-89',
    expectedSeverity: 'Critical',
    expectedEvidence: 'db.query(`SELECT ... ORDER BY ${sortCol}`)',
    files: [
      {
        path: 'src/api/routes/invoices.ts',
        content: `import express from 'express';
import { listInvoices } from '../controllers/invoiceController';
const router = express.Router();
router.get('/invoices', listInvoices);
export default router;
`,
      },
      {
        path: 'src/api/controllers/invoiceController.ts',
        content: `import type { Request, Response } from 'express';
import { fetchSortedInvoices } from '../../services/reportQuery';
export async function listInvoices(req: Request, res: Response) {
  const sortField = String(req.query.sortBy || 'created_at');
  const rows = await fetchSortedInvoices(sortField);
  res.json(rows);
}
`,
      },
      {
        path: 'src/services/reportQuery.ts',
        content: `import { db } from '../db/pool';
export async function fetchSortedInvoices(sortCol: string) {
  const sql = \`SELECT id, amount, status FROM invoices ORDER BY \${sortCol}\`;
  return db.query(sql);
}
`,
      },
    ],
  },
  {
    id: 'HO-01-SQLI-CLEAN',
    title: 'Multi-File Parameterized SQL Query with Explicit Column Allowlist (Clean Control)',
    category: 'Injection',
    subcategory: 'SQL Injection',
    description: 'Maps user sort parameter through a strict constant allowlist and passes filter via parameterized placeholder.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO-01-SQLI-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'src/services/reportQuery.ts',
    expectedRuleIds: ['TAINT-SQL-INJECTION', 'BE-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedEvidence: 'db.query("SELECT ... WHERE status = $1", [status])',
    files: [
      {
        path: 'src/api/routes/invoices.ts',
        content: `import express from 'express';
import { listInvoices } from '../controllers/invoiceController';
const router = express.Router();
router.get('/invoices', listInvoices);
export default router;
`,
      },
      {
        path: 'src/api/controllers/invoiceController.ts',
        content: `import type { Request, Response } from 'express';
import { fetchInvoicesByStatus } from '../../services/reportQuery';
export async function listInvoices(req: Request, res: Response) {
  const status = String(req.query.status || 'paid');
  const rows = await fetchInvoicesByStatus(status);
  res.json(rows);
}
`,
      },
      {
        path: 'src/services/reportQuery.ts',
        content: `import { db } from '../db/pool';
export async function fetchInvoicesByStatus(status: string) {
  return db.query('SELECT id, amount, status FROM invoices WHERE status = $1 ORDER BY created_at DESC', [status]);
}
`,
      },
    ],
  },

  // 2. Multi-file Command Injection via object property propagation
  {
    id: 'HO-02-CMDI-VULN',
    title: 'Multi-File Command Injection via Export Options Object',
    category: 'Injection',
    subcategory: 'Command Injection',
    description: 'User-controlled archive name is wrapped in an options object and passed to an imported export service calling child_process.exec.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO-02-CMDI-CLEAN',
    complexity: 'object_property',
    expectedFile: 'src/services/archiveRunner.ts',
    expectedRuleIds: ['TAINT-CMD-INJECTION', 'BE-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedCwe: 'CWE-78',
    expectedSeverity: 'Critical',
    expectedEvidence: 'exec(`tar -czf /tmp/${opts.label}.tar.gz ./exports`)',
    files: [
      {
        path: 'src/routes/export.ts',
        content: `import express from 'express';
import { createArchive } from '../services/archiveRunner';
const router = express.Router();
router.post('/export', (req, res) => {
  const jobOpts = { label: String(req.body.label || 'bundle'), format: 'tgz' };
  createArchive(jobOpts);
  res.json({ started: true });
});
`,
      },
      {
        path: 'src/services/archiveRunner.ts',
        content: `import { exec } from 'child_process';
export function createArchive(opts: { label: string; format: string }) {
  exec(\`tar -czf /tmp/\${opts.label}.tar.gz ./exports\`);
}
`,
      },
    ],
  },
  {
    id: 'HO-02-CMDI-CLEAN',
    title: 'Safe execFile() with Constant Command and Array Arguments (Clean Control)',
    category: 'Injection',
    subcategory: 'Command Injection',
    description: 'Uses execFile with strict regex validation and shell: false array arguments; resembles shell invocation but is safe.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO-02-CMDI-VULN',
    complexity: 'false_positive_control',
    expectedFile: 'src/services/archiveRunner.ts',
    expectedRuleIds: ['TAINT-CMD-INJECTION', 'BE-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedEvidence: 'execFile("tar", ["-czf", ...], { shell: false })',
    files: [
      {
        path: 'src/routes/export.ts',
        content: `import express from 'express';
import { createArchive } from '../services/archiveRunner';
const router = express.Router();
router.post('/export', (req, res) => {
  const label = String(req.body.label || '');
  if (!/^[a-zA-Z0-9_-]{1,32}$/.test(label)) return res.status(400).end();
  createArchive(label);
  res.json({ started: true });
});
`,
      },
      {
        path: 'src/services/archiveRunner.ts',
        content: `import { execFile } from 'child_process';
export function createArchive(safeLabel: string) {
  execFile('tar', ['-czf', \`/tmp/\${safeLabel}.tar.gz\`, './exports'], { shell: false });
}
`,
      },
    ],
  },

  // 3. Re-exported barrel utility + Path Traversal
  {
    id: 'HO-03-PATH-VULN',
    title: 'Path Traversal Across Re-Exported Barrel Module',
    category: 'API & Backend',
    subcategory: 'Path Traversal',
    description: 'Route passes req.params.doc into a path helper re-exported via utils/index.ts, then reads the file without boundary validation.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO-03-PATH-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'src/routes/documents.ts',
    expectedRuleIds: ['TAINT-PATH-TRAVERSAL', 'BE-PATH-TRAVERSAL'],
    expectedVulnFamilies: ['path-traversal'],
    expectedCwe: 'CWE-22',
    expectedSeverity: 'High',
    expectedEvidence: 'fs.readFileSync(targetPath, "utf8")',
    files: [
      {
        path: 'src/utils/paths.ts',
        content: `import path from 'path';
export function buildDocPath(name: string) {
  return path.join('/srv/docs', name);
}
`,
      },
      {
        path: 'src/utils/index.ts',
        content: `export { buildDocPath } from './paths';
`,
      },
      {
        path: 'src/routes/documents.ts',
        content: `import express from 'express';
import fs from 'fs';
import { buildDocPath } from '../utils';
const router = express.Router();
router.get('/docs/:doc', (req, res) => {
  const targetPath = buildDocPath(req.params.doc);
  const body = fs.readFileSync(targetPath, 'utf8');
  res.type('text/plain').send(body);
});
`,
      },
    ],
  },
  {
    id: 'HO-03-PATH-CLEAN',
    title: 'Canonical Path Confinement with Trailing Separator Check (Clean Control)',
    category: 'API & Backend',
    subcategory: 'Path Traversal',
    description: 'Resolves path against BASE_DIR and enforces resolved.startsWith(BASE_DIR + path.sep) before reading.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO-03-PATH-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'src/routes/documents.ts',
    expectedRuleIds: ['TAINT-PATH-TRAVERSAL', 'BE-PATH-TRAVERSAL'],
    expectedVulnFamilies: ['path-traversal'],
    expectedEvidence: 'resolved.startsWith(base + path.sep)',
    files: [
      {
        path: 'src/routes/documents.ts',
        content: `import express from 'express';
import fs from 'fs';
import path from 'path';
const BASE_DIR = path.resolve('/srv/docs');
const router = express.Router();
router.get('/docs/:doc', (req, res) => {
  const targetPath = path.resolve(BASE_DIR, String(req.params.doc || ''));
  if (!targetPath.startsWith(BASE_DIR + path.sep)) {
    return res.status(403).end();
  }
  const body = fs.readFileSync(targetPath, 'utf8');
  return res.type('text/plain').send(body);
});
`,
      },
    ],
  },

  // 4. Multi-file SSRF via helper returning untrusted URL object
  {
    id: 'HO-04-SSRF-VULN',
    title: 'Multi-File SSRF via Imported Webhook Target Builder',
    category: 'API & Backend',
    subcategory: 'SSRF',
    description: 'Helper extracts req.body.callbackUrl into an object passed to an imported notifier that performs axios.post().',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO-04-SSRF-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'src/jobs/notify.ts',
    expectedRuleIds: ['TAINT-SSRF', 'BE-SSRF'],
    expectedVulnFamilies: ['ssrf'],
    expectedCwe: 'CWE-918',
    expectedSeverity: 'High',
    expectedEvidence: 'axios.post(endpoint, payload)',
    files: [
      {
        path: 'src/jobs/notify.ts',
        content: `import axios from 'axios';
export async function dispatchWebhook(endpoint: string, payload: unknown) {
  return axios.post(endpoint, payload);
}
`,
      },
      {
        path: 'src/routes/webhooks.ts',
        content: `import express from 'express';
import { dispatchWebhook } from '../jobs/notify';
const router = express.Router();
router.post('/webhooks/test', async (req, res) => {
  const target = String(req.body.callbackUrl || '');
  await dispatchWebhook(target, { ping: true });
  res.json({ sent: true });
});
`,
      },
    ],
  },
  {
    id: 'HO-04-SSRF-CLEAN',
    title: 'Allowlisted Outbound Webhook Host Verification (Clean Control)',
    category: 'API & Backend',
    subcategory: 'SSRF',
    description: 'Parses URL and enforces strict hostname allowlist before calling fetch().',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO-04-SSRF-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'src/routes/webhooks.ts',
    expectedRuleIds: ['TAINT-SSRF', 'BE-SSRF'],
    expectedVulnFamilies: ['ssrf'],
    expectedEvidence: 'ALLOWED_HOSTS.includes(parsed.hostname)',
    files: [
      {
        path: 'src/routes/webhooks.ts',
        content: `import express from 'express';
const ALLOWED_HOSTS = ['hooks.partner.example', 'api.partner.example'];
const router = express.Router();
router.post('/webhooks/test', async (req, res) => {
  const parsed = new URL(String(req.body.callbackUrl || ''));
  if (parsed.protocol !== 'https:' || !ALLOWED_HOSTS.includes(parsed.hostname)) {
    return res.status(400).json({ error: 'Invalid host' });
  }
  const resp = await fetch(parsed.toString());
  return res.json({ status: resp.status });
});
`,
      },
    ],
  },

  // 5. Frontend multi-file DOM XSS
  {
    id: 'HO-05-DOMXSS-VULN',
    title: 'Multi-File React DOM XSS via URL Query Helper',
    category: 'Frontend',
    subcategory: 'DOM-based XSS',
    description: 'Client utility reads URLSearchParams from window.location.search and returns unsanitized markup into dangerouslySetInnerHTML.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO-05-DOMXSS-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'src/client/components/NoticeModal.tsx',
    expectedRuleIds: ['TAINT-DOM-XSS', 'FE-DANGEROUS-HTML'],
    expectedVulnFamilies: ['dom-xss'],
    expectedCwe: 'CWE-79',
    expectedSeverity: 'High',
    expectedEvidence: 'dangerouslySetInnerHTML={{ __html: noticeHtml }}',
    files: [
      {
        path: 'src/client/utils/urlState.ts',
        content: `export function readNoticeParam(): string {
  const params = new URLSearchParams(window.location.search);
  return params.get('notice') || '';
}
`,
      },
      {
        path: 'src/client/components/NoticeModal.tsx',
        content: `import React from 'react';
import { readNoticeParam } from '../utils/urlState';
export function NoticeModal() {
  const noticeHtml = readNoticeParam();
  return <section dangerouslySetInnerHTML={{ __html: noticeHtml }} />;
}
`,
      },
    ],
  },
  {
    id: 'HO-05-DOMXSS-CLEAN',
    title: 'Multi-File React DOMPurify Sanitization Control (Clean Control)',
    category: 'Frontend',
    subcategory: 'DOM-based XSS',
    description: 'Sanitizes query-derived HTML with DOMPurify.sanitize() before rendering in React.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO-05-DOMXSS-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'src/client/components/NoticeModal.tsx',
    expectedRuleIds: ['TAINT-DOM-XSS', 'FE-DANGEROUS-HTML'],
    expectedVulnFamilies: ['dom-xss'],
    expectedEvidence: 'DOMPurify.sanitize(raw)',
    files: [
      {
        path: 'src/client/utils/urlState.ts',
        content: `import DOMPurify from 'dompurify';
export function readSafeNoticeParam(): string {
  const params = new URLSearchParams(window.location.search);
  return DOMPurify.sanitize(params.get('notice') || '');
}
`,
      },
      {
        path: 'src/client/components/NoticeModal.tsx',
        content: `import React from 'react';
import { readSafeNoticeParam } from '../utils/urlState';
export function NoticeModal() {
  const safeHtml = readSafeNoticeParam();
  return <section dangerouslySetInnerHTML={{ __html: safeHtml }} />;
}
`,
      },
    ],
  },

  // 6. Cross-file Express Open Redirect with variable reassignment
  {
    id: 'HO-06-REDIRECT-VULN',
    title: 'Cross-File Express Open Redirect via Imported Controller',
    category: 'Frontend',
    subcategory: 'Unsafe URL Handling',
    description: 'Route mounts imported SSO controller which reassigns query parameter and passes it to res.redirect().',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO-06-REDIRECT-CLEAN',
    complexity: 'reassignment',
    expectedFile: 'src/controllers/ssoRedirect.ts',
    expectedRuleIds: ['TAINT-OPEN-REDIRECT'],
    expectedVulnFamilies: ['open-redirect'],
    expectedCwe: 'CWE-601',
    expectedSeverity: 'Medium',
    expectedEvidence: 'res.redirect(destination)',
    files: [
      {
        path: 'src/routes/sso.ts',
        content: `import express from 'express';
import { handleSsoCallback } from '../controllers/ssoRedirect';
const router = express.Router();
router.get('/sso/callback', handleSsoCallback);
`,
      },
      {
        path: 'src/controllers/ssoRedirect.ts',
        content: `import type { Request, Response } from 'express';
export function handleSsoCallback(req: Request, res: Response) {
  let destination = '/dashboard';
  if (req.query.returnTo) {
    destination = String(req.query.returnTo);
  }
  return res.redirect(destination);
}
`,
      },
    ],
  },
  {
    id: 'HO-06-REDIRECT-CLEAN',
    title: 'Guarded Relative-Only Express Redirect (Clean Control)',
    category: 'Frontend',
    subcategory: 'Unsafe URL Handling',
    description: 'Verifies redirect target starts with / and not // before redirecting.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO-06-REDIRECT-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'src/controllers/ssoRedirect.ts',
    expectedRuleIds: ['TAINT-OPEN-REDIRECT'],
    expectedVulnFamilies: ['open-redirect'],
    expectedEvidence: 'startsWith("/") && !startsWith("//")',
    files: [
      {
        path: 'src/controllers/ssoRedirect.ts',
        content: `import type { Request, Response } from 'express';
export function handleSsoCallback(req: Request, res: Response) {
  const raw = String(req.query.returnTo || '/dashboard');
  if (!raw.startsWith('/') || raw.startsWith('//')) {
    return res.redirect('/dashboard');
  }
  return res.redirect(raw);
}
`,
      },
    ],
  },

  // 7. Cross-file Dynamic Code Execution vs Lookalike Clean ORM/Array Code
  {
    id: 'HO-07-CODEEXEC-VULN',
    title: 'Multi-File Dynamic Code Execution via Imported Formula Evaluator',
    category: 'Injection',
    subcategory: 'Code Injection',
    description: 'Express route sends user formula string to an imported calculator module that compiles it via new Function().',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO-07-LOOKALIKE-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'src/calc/engine.ts',
    expectedRuleIds: ['TAINT-DYNAMIC-CODE-EXEC', 'BE-DYNAMIC-CODE-EXEC'],
    expectedVulnFamilies: ['dynamic-code-execution'],
    expectedCwe: 'CWE-95',
    expectedSeverity: 'Critical',
    expectedEvidence: 'new Function("ctx", "return " + expr)',
    files: [
      {
        path: 'src/calc/engine.ts',
        content: `export function evaluateRule(expr: string, ctx: Record<string, number>) {
  const fn = new Function('ctx', 'return ' + expr);
  return fn(ctx);
}
`,
      },
      {
        path: 'src/routes/pricing.ts',
        content: `import express from 'express';
import { evaluateRule } from '../calc/engine';
const router = express.Router();
router.post('/pricing/preview', (req, res) => {
  const formula = String(req.body.formula || '0');
  const total = evaluateRule(formula, { base: 100 });
  res.json({ total });
});
`,
      },
    ],
  },
  {
    id: 'HO-07-LOOKALIKE-CLEAN',
    title: 'Clean TypeORM/Prisma Query & Array.find Lookalike (Complex Negative Control)',
    category: 'Injection',
    subcategory: 'NoSQL Injection',
    description: 'Uses TypeORM/Prisma { where: { tenantId } } and Array.prototype.find(); superficially resembles MongoDB queries but is clean.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO-07-CODEEXEC-VULN',
    complexity: 'false_positive_control',
    expectedFile: 'src/routes/tenants.ts',
    expectedRuleIds: ['TAINT-NOSQL-INJECTION', 'BE-NOSQL-INJECTION', 'TAINT-SQL-INJECTION'],
    expectedVulnFamilies: ['nosql-injection', 'sql-injection'],
    expectedEvidence: 'prisma.tenant.findOne({ where: { id } }) & items.find(...)',
    files: [
      {
        path: 'src/routes/tenants.ts',
        content: `import express from 'express';
import { prisma } from '../db/prisma';
const CACHED_PLANS = [{ id: 'pro', seats: 25 }, { id: 'starter', seats: 5 }];
const router = express.Router();
router.post('/tenants/lookup', async (req, res) => {
  const tenantId = String(req.body.tenantId || '');
  const planId = String(req.body.planId || '');
  const tenant = await prisma.tenant.findOne({ where: { id: tenantId } });
  const plan = CACHED_PLANS.find((item) => item.id === planId);
  res.json({ tenant, plan });
});
`,
      },
    ],
  },

  // 8. Nested Auth/JWT Unverified Decode vs Hardened Auth Module
  {
    id: 'HO-08-JWT-VULN',
    title: 'Unverified JWT Decode Inside Nested Security Utility',
    category: 'Auth & Authz',
    subcategory: 'JWT Validation Failures',
    description: 'Security helper parses Authorization header using jwt.decode() without cryptographic verification.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'HO-08-AUTH-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'src/security/tokenParser.ts',
    expectedRuleIds: ['BE-JWT-DECODE-UNVERIFIED'],
    expectedVulnFamilies: ['weak-jwt-verification'],
    expectedCwe: 'CWE-347',
    expectedSeverity: 'Critical',
    expectedEvidence: 'jwt.decode(rawToken)',
    files: [
      {
        path: 'src/security/tokenParser.ts',
        content: `import jwt from 'jsonwebtoken';
import type { Request } from 'express';
export function extractClaims(req: Request) {
  const rawToken = (req.headers.authorization || '').replace(/^Bearer\\s+/i, '');
  return jwt.decode(rawToken);
}
`,
      },
      {
        path: 'src/routes/adminPanel.ts',
        content: `import express from 'express';
import { extractClaims } from '../security/tokenParser';
const router = express.Router();
router.get('/admin/stats', (req, res) => {
  const claims = extractClaims(req) as { role?: string } | null;
  if (claims?.role !== 'admin') return res.status(403).end();
  return res.json({ ok: true });
});
`,
      },
    ],
  },
  {
    id: 'HO-08-AUTH-CLEAN',
    title: 'Hardened JWT Verify, Scrypt Hash & Helmet Security Controls (Clean Control)',
    category: 'Auth & Authz',
    subcategory: 'JWT Validation Failures',
    description: 'Uses jwt.verify with explicit HS256 algorithm allowlist, scrypt password hashing, and helmet.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'HO-08-JWT-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'src/security/tokenParser.ts',
    expectedRuleIds: ['BE-JWT-DECODE-UNVERIFIED', 'BE-WEAK-HASH'],
    expectedVulnFamilies: ['weak-jwt-verification', 'weak-password-hash'],
    expectedEvidence: 'jwt.verify(rawToken, secret, { algorithms: ["HS256"] })',
    files: [
      {
        path: 'src/security/tokenParser.ts',
        content: `import crypto from 'crypto';
import jwt from 'jsonwebtoken';
import type { Request } from 'express';
export function verifyClaims(req: Request) {
  const rawToken = (req.headers.authorization || '').replace(/^Bearer\\s+/i, '');
  return jwt.verify(rawToken, process.env.JWT_SECRET!, { algorithms: ['HS256'] });
}
export function hashSecret(password: string) {
  const salt = crypto.randomBytes(16).toString('hex');
  return crypto.scryptSync(password, salt, 64).toString('hex');
}
`,
      },
    ],
  },
];
