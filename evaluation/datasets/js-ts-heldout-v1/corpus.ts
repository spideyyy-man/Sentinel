/**
 * Phase 11 — Independent Blind Held-Out JavaScript/TypeScript Corpus (`js-ts-heldout-v1`).
 *
 * GOVERNANCE INVARIANT:
 *   - 30 unseen multi-file realistic JS/TS applications (15 vulnerable + 15 clean controls).
 *   - Frozen with SHA-256 manifest BEFORE single-shot evaluation.
 *   - NEVER inspected for rule tuning or modified after evaluation!
 *   - Covers:
 *       A. Express / Node Contextual Security Configuration (12: 6 vuln, 6 clean)
 *       B. Cross-File SQLi, CMDi, XSS, Path Traversal, SSRF, Open Redirect & IDOR (18: 9 vuln, 9 clean)
 */

import type { SyntheticFixtureCase } from '../../types';

export const JS_TS_HELDOUT_V1_CORPUS: SyntheticFixtureCase[] = [
  // ============================================================================
  // A. EXPRESS / NODE CONTEXTUAL SECURITY CONFIGURATION (12: 6 vuln, 6 clean)
  // ============================================================================
  {
    id: 'JSHO1-01-EXPRESS-CORS-REFLECT-VULN',
    title: 'Express API reflects arbitrary Origin with credentials enabled',
    category: 'Security Misconfiguration',
    subcategory: 'express-cors-reflect',
    description: 'Express server enables cors({ origin: true, credentials: true }).',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'JSHO1-07-EXPRESS-CORS-ALLOWLIST-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'src/app.js',
    expectedRuleIds: ['CFG-CTX-CORS', 'CORS-WILDCARD-CREDS'],
    expectedVulnFamilies: ['config', 'cors'],
    expectedCwe: 'CWE-942',
    expectedEvidence: 'origin: true',
    files: [
      {
        path: 'package.json',
        content: `{"name":"jsho1-01","dependencies":{"express":"4.19.2","cors":"2.8.5","helmet":"7.1.0"}}`,
      },
      {
        path: 'src/app.js',
        content: `const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const app = express();
app.disable('x-powered-by');
app.use(helmet());
app.use(cors({ origin: true, credentials: true }));
app.get('/api/me', (_req, res) => res.json({ user: 'alice' }));
module.exports = app;
`,
      },
    ],
  },
  {
    id: 'JSHO1-02-EXPRESS-CORS-SUBSTRING-VULN',
    title: 'Express CORS origin validator uses bypassable includes() substring check',
    category: 'Security Misconfiguration',
    subcategory: 'express-cors-substring',
    description: 'Allows any origin containing "example.com" such as https://example.com.attacker.test.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'JSHO1-07-EXPRESS-CORS-ALLOWLIST-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'src/middleware/cors.js',
    expectedRuleIds: ['CFG-CTX-CORS'],
    expectedVulnFamilies: ['config', 'cors'],
    expectedCwe: 'CWE-942',
    expectedEvidence: 'origin.includes',
    files: [
      {
        path: 'package.json',
        content: `{"name":"jsho1-02","dependencies":{"express":"4.19.2","cors":"2.8.5"}}`,
      },
      {
        path: 'src/middleware/cors.js',
        content: `const cors = require('cors');
module.exports = cors({
  origin: (origin, cb) => {
    if (!origin || origin.includes('example.com')) {
      return cb(null, true);
    }
    cb(new Error('Blocked'));
  },
  credentials: true,
});
`,
      },
    ],
  },
  {
    id: 'JSHO1-03-EXPRESS-TRUST-PROXY-TRUE-VULN',
    title: 'Express app sets trust proxy to boolean true',
    category: 'Security Misconfiguration',
    subcategory: 'express-trust-proxy',
    description: 'Unrestricted trust proxy allows X-Forwarded-For spoofing.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'JSHO1-08-EXPRESS-TRUST-PROXY-1-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'src/server.ts',
    expectedRuleIds: ['CFG-CTX-PROXY'],
    expectedVulnFamilies: ['config'],
    expectedCwe: 'CWE-348',
    expectedEvidence: "app.set('trust proxy', true)",
    files: [
      {
        path: 'package.json',
        content: `{"name":"jsho1-03","dependencies":{"express":"4.19.2","helmet":"7.1.0"}}`,
      },
      {
        path: 'src/server.ts',
        content: `import express from 'express';
import helmet from 'helmet';
const app = express();
app.disable('x-powered-by');
app.use(helmet());
app.set('trust proxy', true);
app.get('/ping', (_req, res) => res.json({ ok: true }));
export default app;
`,
      },
    ],
  },
  {
    id: 'JSHO1-04-EXPRESS-COOKIE-INSECURE-VULN',
    title: 'Express session sets httpOnly: false and secure: false',
    category: 'Security Misconfiguration',
    subcategory: 'express-cookie-insecure',
    description: 'Exposes session cookie to XSS theft and cleartext interception.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'JSHO1-09-EXPRESS-COOKIE-HARDENED-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'src/auth/session.js',
    expectedRuleIds: ['CFG-CTX-COOKIE', 'INSECURE-COOKIE'],
    expectedVulnFamilies: ['config'],
    expectedCwe: 'CWE-614',
    expectedEvidence: 'httpOnly: false',
    files: [
      {
        path: 'package.json',
        content: `{"name":"jsho1-04","dependencies":{"express":"4.19.2","express-session":"1.18.0"}}`,
      },
      {
        path: 'src/auth/session.js',
        content: `const session = require('express-session');
module.exports = session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: false, secure: false, sameSite: 'none' },
});
`,
      },
    ],
  },
  {
    id: 'JSHO1-05-EXPRESS-SECRET-FALLBACK-VULN',
    title: 'Express production config uses hardcoded session secret fallback',
    category: 'Hardcoded Secrets & Credentials',
    subcategory: 'express-secret-fallback',
    description: 'Falls back to static hardcoded secret string in production config.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'JSHO1-10-EXPRESS-SECRET-ENV-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'src/config/prod.ts',
    expectedRuleIds: ['CFG-CTX-SECRET', 'SECRET-GENERIC'],
    expectedVulnFamilies: ['secrets', 'config'],
    expectedCwe: 'CWE-798',
    expectedEvidence: 'SESSION_SECRET',
    files: [
      {
        path: 'package.json',
        content: `{"name":"jsho1-05","dependencies":{"express":"4.19.2"}}`,
      },
      {
        path: 'src/config/prod.ts',
        content: `export const prodConfig = {
  environment: 'production',
  sessionSecret: process.env.SESSION_SECRET || 'prod_live_cookie_signing_key_554433',
};
`,
      },
    ],
  },
  {
    id: 'JSHO1-06-EXPRESS-MIDDLEWARE-ORDER-VULN',
    title: 'Express mounts API routes before helmet() security headers middleware',
    category: 'Security Misconfiguration',
    subcategory: 'express-middleware-order',
    description: 'helmet() registered after routes so API responses do not receive security headers.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'JSHO1-11-EXPRESS-MIDDLEWARE-ORDER-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'src/index.js',
    expectedRuleIds: ['CFG-CTX-MIDDLEWARE'],
    expectedVulnFamilies: ['config'],
    expectedCwe: 'CWE-693',
    expectedEvidence: 'app.use(helmet())',
    files: [
      {
        path: 'package.json',
        content: `{"name":"jsho1-06","dependencies":{"express":"4.19.2","helmet":"7.1.0"}}`,
      },
      {
        path: 'src/index.js',
        content: `const express = require('express');
const helmet = require('helmet');
const app = express();
app.disable('x-powered-by');
app.get('/api/status', (_req, res) => res.json({ status: 'up' }));
app.use(helmet());
module.exports = app;
`,
      },
    ],
  },
  {
    id: 'JSHO1-07-EXPRESS-CORS-ALLOWLIST-CLEAN',
    title: 'Express API enforces strict CORS origin allowlist with helmet',
    category: 'Security Misconfiguration',
    subcategory: 'express-cors-allowlist-clean',
    description: 'Explicit trusted origins with helmet and disabled x-powered-by.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'JSHO1-01-EXPRESS-CORS-REFLECT-VULN',
    complexity: 'multi_file',
    expectedFile: 'src/app.js',
    expectedRuleIds: ['CFG-CTX-CORS'],
    expectedVulnFamilies: ['config', 'cors'],
    expectedCwe: 'CWE-942',
    expectedEvidence: 'https://portal.example.com',
    files: [
      {
        path: 'package.json',
        content: `{"name":"jsho1-07","dependencies":{"express":"4.19.2","cors":"2.8.5","helmet":"7.1.0"}}`,
      },
      {
        path: 'src/app.js',
        content: `const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const app = express();
app.disable('x-powered-by');
app.use(helmet());
app.use(cors({ origin: ['https://portal.example.com'], credentials: true }));
app.get('/api/me', (_req, res) => res.json({ user: 'alice' }));
module.exports = app;
`,
      },
    ],
  },
  {
    id: 'JSHO1-08-EXPRESS-TRUST-PROXY-1-CLEAN',
    title: 'Express app sets trust proxy to explicit single hop (1)',
    category: 'Security Misconfiguration',
    subcategory: 'express-trust-proxy-clean',
    description: 'Trusts only 1 reverse proxy hop.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'JSHO1-03-EXPRESS-TRUST-PROXY-TRUE-VULN',
    complexity: 'multi_file',
    expectedFile: 'src/server.ts',
    expectedRuleIds: ['CFG-CTX-PROXY'],
    expectedVulnFamilies: ['config'],
    expectedCwe: 'CWE-348',
    expectedEvidence: "app.set('trust proxy', 1)",
    files: [
      {
        path: 'package.json',
        content: `{"name":"jsho1-08","dependencies":{"express":"4.19.2","helmet":"7.1.0"}}`,
      },
      {
        path: 'src/server.ts',
        content: `import express from 'express';
import helmet from 'helmet';
const app = express();
app.disable('x-powered-by');
app.use(helmet());
app.set('trust proxy', 1);
app.get('/ping', (_req, res) => res.json({ ok: true }));
export default app;
`,
      },
    ],
  },
  {
    id: 'JSHO1-09-EXPRESS-COOKIE-HARDENED-CLEAN',
    title: 'Express session hardens cookie flags with HttpOnly, Secure, SameSite=lax',
    category: 'Security Misconfiguration',
    subcategory: 'express-cookie-clean',
    description: 'All cookie hardening flags set properly.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'JSHO1-04-EXPRESS-COOKIE-INSECURE-VULN',
    complexity: 'multi_file',
    expectedFile: 'src/auth/session.js',
    expectedRuleIds: ['CFG-CTX-COOKIE'],
    expectedVulnFamilies: ['config'],
    expectedCwe: 'CWE-614',
    expectedEvidence: 'httpOnly: true',
    files: [
      {
        path: 'package.json',
        content: `{"name":"jsho1-09","dependencies":{"express":"4.19.2","express-session":"1.18.0"}}`,
      },
      {
        path: 'src/auth/session.js',
        content: `const session = require('express-session');
if (!process.env.SESSION_SECRET) throw new Error('SESSION_SECRET required');
module.exports = session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, secure: true, sameSite: 'lax' },
});
`,
      },
    ],
  },
  {
    id: 'JSHO1-10-EXPRESS-SECRET-ENV-CLEAN',
    title: 'Express production config requires secret from environment without fallback',
    category: 'Hardcoded Secrets & Credentials',
    subcategory: 'express-secret-env-clean',
    description: 'Throws if SESSION_SECRET is unset; .env.example contains placeholder.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'JSHO1-05-EXPRESS-SECRET-FALLBACK-VULN',
    complexity: 'multi_file',
    expectedFile: 'src/config/prod.ts',
    expectedRuleIds: ['CFG-CTX-SECRET'],
    expectedVulnFamilies: ['secrets', 'config'],
    expectedCwe: 'CWE-798',
    expectedEvidence: 'process.env.SESSION_SECRET',
    files: [
      {
        path: 'package.json',
        content: `{"name":"jsho1-10","dependencies":{"express":"4.19.2"}}`,
      },
      {
        path: 'src/config/prod.ts',
        content: `if (!process.env.SESSION_SECRET) {
  throw new Error('SESSION_SECRET required');
}
export const prodConfig = {
  environment: 'production',
  sessionSecret: process.env.SESSION_SECRET,
};
`,
      },
      {
        path: '.env.example',
        content: `SESSION_SECRET=REPLACE_ME_IN_PRODUCTION\n`,
      },
    ],
  },
  {
    id: 'JSHO1-11-EXPRESS-MIDDLEWARE-ORDER-CLEAN',
    title: 'Express registers helmet() before all route handlers',
    category: 'Security Misconfiguration',
    subcategory: 'express-middleware-order-clean',
    description: 'helmet() is applied before mounting API routes.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'JSHO1-06-EXPRESS-MIDDLEWARE-ORDER-VULN',
    complexity: 'multi_file',
    expectedFile: 'src/index.js',
    expectedRuleIds: ['CFG-CTX-MIDDLEWARE'],
    expectedVulnFamilies: ['config'],
    expectedCwe: 'CWE-693',
    expectedEvidence: 'app.use(helmet())',
    files: [
      {
        path: 'package.json',
        content: `{"name":"jsho1-11","dependencies":{"express":"4.19.2","helmet":"7.1.0"}}`,
      },
      {
        path: 'src/index.js',
        content: `const express = require('express');
const helmet = require('helmet');
const app = express();
app.disable('x-powered-by');
app.use(helmet());
app.get('/api/status', (_req, res) => res.json({ status: 'up' }));
module.exports = app;
`,
      },
    ],
  },
  {
    id: 'JSHO1-12-EXPRESS-DEV-ONLY-CONFIG-CLEAN',
    title: 'Express dev-only config paired with hardened prod config',
    category: 'Security Misconfiguration',
    subcategory: 'express-dev-prod-split-clean',
    description: 'Development file is isolated from hardened production config.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'JSHO1-05-EXPRESS-SECRET-FALLBACK-VULN',
    complexity: 'multi_file',
    expectedFile: 'src/config/prod.js',
    expectedRuleIds: ['CFG-CTX-SECRET'],
    expectedVulnFamilies: ['config'],
    expectedCwe: 'CWE-798',
    expectedEvidence: 'process.env.API_SECRET',
    files: [
      {
        path: 'package.json',
        content: `{"name":"jsho1-12","dependencies":{"express":"4.19.2","helmet":"7.1.0"}}`,
      },
      {
        path: 'src/config/dev.js',
        content: `module.exports = { env: 'development', logLevel: 'debug' };\n`,
      },
      {
        path: 'src/config/prod.js',
        content: `if (!process.env.API_SECRET) throw new Error('API_SECRET missing');
module.exports = { env: 'production', apiSecret: process.env.API_SECRET };
`,
      },
    ],
  },

  // ============================================================================
  // B. CROSS-FILE SQLI, CMDI, XSS, PATH, SSRF, REDIRECT, IDOR (18: 9v, 9c)
  // ============================================================================
  {
    id: 'JSHO1-13-SQLI-XFILE-VULN',
    title: 'Express route passes untrusted search term across service into template SQL query',
    category: 'SQL Injection',
    subcategory: 'express-sqli-xfile',
    description: 'req.query.term flows across repository module into db.query template string.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'JSHO1-22-SQLI-PARAM-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'src/repo/catalogRepo.js',
    expectedRuleIds: ['SQLI-TEMPLATE-LITERAL', 'TAINT-SQLI'],
    expectedVulnFamilies: ['sqli'],
    expectedCwe: 'CWE-89',
    expectedEvidence: 'db.query(',
    files: [
      {
        path: 'src/routes/catalog.js',
        content: `const express = require('express');
const { findProducts } = require('../repo/catalogRepo');
const router = express.Router();

router.get('/products', async (req, res) => {
  const rows = await findProducts(req.query.term);
  res.json(rows);
});
module.exports = router;
`,
      },
      {
        path: 'src/repo/catalogRepo.js',
        content: `async function findProducts(term) {
  return db.query(\`SELECT id, title FROM products WHERE title LIKE '%\${term}%'\`);
}
module.exports = { findProducts };
`,
      },
    ],
  },
  {
    id: 'JSHO1-14-CMDI-XFILE-VULN',
    title: 'Express controller passes req.body.filename to child_process.exec in helper',
    category: 'Command Injection',
    subcategory: 'express-cmdi-xfile',
    description: 'Untrusted filename reaches child_process.exec across service module.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'JSHO1-23-CMDI-EXECFILE-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'src/services/pdfService.js',
    expectedRuleIds: ['CMDI-EXEC', 'TAINT-CMDI'],
    expectedVulnFamilies: ['cmdi'],
    expectedCwe: 'CWE-78',
    expectedEvidence: 'exec(',
    files: [
      {
        path: 'src/routes/pdf.js',
        content: `const express = require('express');
const { convertPdf } = require('../services/pdfService');
const router = express.Router();

router.post('/convert', (req, res) => {
  convertPdf(req.body.file, (err, out) => res.send(out));
});
module.exports = router;
`,
      },
      {
        path: 'src/services/pdfService.js',
        content: `const { exec } = require('child_process');
function convertPdf(file, cb) {
  exec(\`pdftotext \${file} -\`, cb);
}
module.exports = { convertPdf };
`,
      },
    ],
  },
  {
    id: 'JSHO1-15-DOM-XSS-VULN',
    title: 'React component renders untrusted bio HTML via dangerouslySetInnerHTML',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'react-dangerous-html',
    description: 'Unsanitized URL parameter rendered via dangerouslySetInnerHTML.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'JSHO1-24-DOM-XSS-DOMPURIFY-CLEAN',
    complexity: 'single_file',
    expectedFile: 'src/components/BioBanner.tsx',
    expectedRuleIds: ['XSS-DANGEROUSLY-SET-HTML', 'TAINT-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: 'dangerouslySetInnerHTML',
    files: [
      {
        path: 'src/components/BioBanner.tsx',
        content: `import React from 'react';
export function BioBanner() {
  const params = new URLSearchParams(window.location.search);
  const bio = params.get('bio') || '';
  return <div dangerouslySetInnerHTML={{ __html: bio }} />;
}
`,
      },
    ],
  },
  {
    id: 'JSHO1-16-REFLECTED-XSS-VULN',
    title: 'Express route reflects req.query.msg directly into HTML res.send',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'express-reflected-xss',
    description: 'Untrusted query param concatenated into HTML response.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'JSHO1-25-JSON-RESPONSE-CLEAN',
    complexity: 'single_file',
    expectedFile: 'src/routes/notice.js',
    expectedRuleIds: ['XSS-REFLECTED', 'TAINT-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: 'res.send(',
    files: [
      {
        path: 'src/routes/notice.js',
        content: `const express = require('express');
const router = express.Router();

router.get('/notice', (req, res) => {
  const msg = req.query.msg || '';
  res.send(\`<html><body><h1>\${msg}</h1></body></html>\`);
});
module.exports = router;
`,
      },
    ],
  },
  {
    id: 'JSHO1-17-PATH-TRAVERSAL-VULN',
    title: 'Express download handler reads file path from req.query without confinement',
    category: 'Path Traversal',
    subcategory: 'express-path-traversal',
    description: 'Untrusted file parameter passed to fs.readFileSync after path.join.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'JSHO1-26-PATH-CONFINED-CLEAN',
    complexity: 'single_file',
    expectedFile: 'src/routes/downloads.js',
    expectedRuleIds: ['PATH-TRAVERSAL', 'TAINT-PATH'],
    expectedVulnFamilies: ['path-traversal'],
    expectedCwe: 'CWE-22',
    expectedEvidence: 'fs.readFileSync',
    files: [
      {
        path: 'src/routes/downloads.js',
        content: `const express = require('express');
const fs = require('fs');
const path = require('path');
const router = express.Router();

router.get('/download', (req, res) => {
  const target = path.join('/srv/reports', req.query.name);
  res.send(fs.readFileSync(target, 'utf8'));
});
module.exports = router;
`,
      },
    ],
  },
  {
    id: 'JSHO1-18-SSRF-FETCH-VULN',
    title: 'Express route fetches user-supplied URL via fetch()',
    category: 'Server-Side Request Forgery (SSRF)',
    subcategory: 'express-ssrf-fetch',
    description: 'req.query.endpoint flows directly into server-side fetch().',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'JSHO1-27-SSRF-ALLOWLIST-CLEAN',
    complexity: 'single_file',
    expectedFile: 'src/routes/proxy.js',
    expectedRuleIds: ['SSRF-FETCH', 'TAINT-SSRF'],
    expectedVulnFamilies: ['ssrf'],
    expectedCwe: 'CWE-918',
    expectedEvidence: 'fetch(',
    files: [
      {
        path: 'src/routes/proxy.js',
        content: `const express = require('express');
const router = express.Router();

router.get('/fetch', async (req, res) => {
  const resp = await fetch(req.query.endpoint);
  res.send(await resp.text());
});
module.exports = router;
`,
      },
    ],
  },
  {
    id: 'JSHO1-19-OPEN-REDIRECT-VULN',
    title: 'Express callback redirects directly to req.query.returnTo',
    category: 'Open Redirect',
    subcategory: 'express-open-redirect',
    description: 'Unvalidated redirect target from query string.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'JSHO1-28-REDIRECT-ALLOWLIST-CLEAN',
    complexity: 'single_file',
    expectedFile: 'src/routes/callback.js',
    expectedRuleIds: ['OPEN-REDIRECT', 'TAINT-REDIRECT'],
    expectedVulnFamilies: ['open-redirect'],
    expectedCwe: 'CWE-601',
    expectedEvidence: 'res.redirect(',
    files: [
      {
        path: 'src/routes/callback.js',
        content: `const express = require('express');
const router = express.Router();

router.get('/callback', (req, res) => {
  res.redirect(req.query.returnTo);
});
module.exports = router;
`,
      },
    ],
  },
  {
    id: 'JSHO1-20-IDOR-INVOICE-VULN',
    title: 'Express route returns invoice by params.id without ownership check',
    category: 'Broken Access Control & IDOR',
    subcategory: 'express-idor',
    description: 'Authenticated endpoint fetches Invoice.findById(req.params.id) without verifying req.user.id.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'JSHO1-29-IDOR-OWNER-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'src/routes/invoices.js',
    expectedRuleIds: ['IDOR-MISSING-OWNERSHIP', 'AUTH-IDOR'],
    expectedVulnFamilies: ['idor', 'auth'],
    expectedCwe: 'CWE-639',
    expectedEvidence: 'findById',
    files: [
      {
        path: 'src/middleware/auth.js',
        content: `function requireAuth(req, res, next) {
  if (!req.user) return res.status(401).end();
  next();
}
module.exports = { requireAuth };
`,
      },
      {
        path: 'src/routes/invoices.js',
        content: `const express = require('express');
const { requireAuth } = require('../middleware/auth');
const router = express.Router();

router.get('/invoices/:id', requireAuth, async (req, res) => {
  const invoice = await Invoice.findById(req.params.id);
  res.json(invoice);
});
module.exports = router;
`,
      },
    ],
  },
  {
    id: 'JSHO1-21-NOSQL-INJECTION-VULN',
    title: 'Express login passes raw req.body object directly into MongoDB findOne',
    category: 'NoSQL Injection',
    subcategory: 'express-nosql',
    description: 'Allows $ne / $gt operator injection via unvalidated req.body fields.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'JSHO1-30-NOSQL-TYPED-CLEAN',
    complexity: 'single_file',
    expectedFile: 'src/routes/login.js',
    expectedRuleIds: ['NOSQL-INJECTION', 'TAINT-NOSQL'],
    expectedVulnFamilies: ['nosqli', 'sqli'],
    expectedCwe: 'CWE-943',
    expectedEvidence: 'findOne',
    files: [
      {
        path: 'src/routes/login.js',
        content: `const express = require('express');
const router = express.Router();

router.post('/login', async (req, res) => {
  const user = await User.findOne({ email: req.body.email, token: req.body.token });
  res.json({ ok: Boolean(user) });
});
module.exports = router;
`,
      },
    ],
  },
  {
    id: 'JSHO1-22-SQLI-PARAM-CLEAN',
    title: 'Express catalog repo uses parameterized SQL placeholders',
    category: 'SQL Injection',
    subcategory: 'express-sqli-param-clean',
    description: 'Passes term as bind parameter [$1].',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'JSHO1-13-SQLI-XFILE-VULN',
    complexity: 'cross_file',
    expectedFile: 'src/repo/catalogRepo.js',
    expectedRuleIds: ['SQLI-TEMPLATE-LITERAL'],
    expectedVulnFamilies: ['sqli'],
    expectedCwe: 'CWE-89',
    expectedEvidence: 'db.query(',
    files: [
      {
        path: 'src/routes/catalog.js',
        content: `const express = require('express');
const { findProducts } = require('../repo/catalogRepo');
const router = express.Router();

router.get('/products', async (req, res) => {
  const rows = await findProducts(String(req.query.term || ''));
  res.json(rows);
});
module.exports = router;
`,
      },
      {
        path: 'src/repo/catalogRepo.js',
        content: `async function findProducts(term) {
  return db.query('SELECT id, title FROM products WHERE title LIKE $1', [\`%\${term}%\`]);
}
module.exports = { findProducts };
`,
      },
    ],
  },
  {
    id: 'JSHO1-23-CMDI-EXECFILE-CLEAN',
    title: 'Express PDF service uses execFile with validated filename and no shell',
    category: 'Command Injection',
    subcategory: 'express-cmdi-execfile-clean',
    description: 'Validates filename regex and calls execFile with argument array.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'JSHO1-14-CMDI-XFILE-VULN',
    complexity: 'cross_file',
    expectedFile: 'src/services/pdfService.js',
    expectedRuleIds: ['CMDI-EXEC'],
    expectedVulnFamilies: ['cmdi'],
    expectedCwe: 'CWE-78',
    expectedEvidence: 'execFile',
    files: [
      {
        path: 'src/routes/pdf.js',
        content: `const express = require('express');
const { convertPdf } = require('../services/pdfService');
const router = express.Router();

router.post('/convert', (req, res) => {
  const file = String(req.body.file || '');
  if (!/^[a-zA-Z0-9_-]+\\.pdf$/.test(file)) return res.status(400).end();
  convertPdf(file, (err, out) => res.send(out));
});
module.exports = router;
`,
      },
      {
        path: 'src/services/pdfService.js',
        content: `const { execFile } = require('child_process');
function convertPdf(file, cb) {
  execFile('pdftotext', [file, '-'], { shell: false }, cb);
}
module.exports = { convertPdf };
`,
      },
    ],
  },
  {
    id: 'JSHO1-24-DOM-XSS-DOMPURIFY-CLEAN',
    title: 'React component sanitizes bio HTML with DOMPurify before rendering',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'react-dompurify-clean',
    description: 'Sanitizes user HTML with DOMPurify.sanitize().',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'JSHO1-15-DOM-XSS-VULN',
    complexity: 'single_file',
    expectedFile: 'src/components/BioBanner.tsx',
    expectedRuleIds: ['XSS-DANGEROUSLY-SET-HTML'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: 'DOMPurify.sanitize',
    files: [
      {
        path: 'src/components/BioBanner.tsx',
        content: `import React from 'react';
import DOMPurify from 'dompurify';
export function BioBanner() {
  const params = new URLSearchParams(window.location.search);
  const clean = DOMPurify.sanitize(params.get('bio') || '');
  return <div dangerouslySetInnerHTML={{ __html: clean }} />;
}
`,
      },
    ],
  },
  {
    id: 'JSHO1-25-JSON-RESPONSE-CLEAN',
    title: 'Express route returns JSON response instead of raw HTML interpolation',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'express-json-clean',
    description: 'Uses res.json({ msg }) safely.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'JSHO1-16-REFLECTED-XSS-VULN',
    complexity: 'single_file',
    expectedFile: 'src/routes/notice.js',
    expectedRuleIds: ['XSS-REFLECTED'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: 'res.json',
    files: [
      {
        path: 'src/routes/notice.js',
        content: `const express = require('express');
const router = express.Router();

router.get('/notice', (req, res) => {
  res.json({ message: String(req.query.msg || '') });
});
module.exports = router;
`,
      },
    ],
  },
  {
    id: 'JSHO1-26-PATH-CONFINED-CLEAN',
    title: 'Express download route enforces path.resolve confinement inside BASE_DIR',
    category: 'Path Traversal',
    subcategory: 'express-path-confined-clean',
    description: 'Checks resolved path startsWith BASE_DIR before reading.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'JSHO1-17-PATH-TRAVERSAL-VULN',
    complexity: 'single_file',
    expectedFile: 'src/routes/downloads.js',
    expectedRuleIds: ['PATH-TRAVERSAL'],
    expectedVulnFamilies: ['path-traversal'],
    expectedCwe: 'CWE-22',
    expectedEvidence: 'startsWith',
    files: [
      {
        path: 'src/routes/downloads.js',
        content: `const express = require('express');
const fs = require('fs');
const path = require('path');
const router = express.Router();
const BASE_DIR = path.resolve('/srv/reports');

router.get('/download', (req, res) => {
  const safeName = path.basename(String(req.query.name || ''));
  const target = path.resolve(BASE_DIR, safeName);
  if (!target.startsWith(BASE_DIR + path.sep)) return res.status(403).end();
  res.send(fs.readFileSync(target, 'utf8'));
});
module.exports = router;
`,
      },
    ],
  },
  {
    id: 'JSHO1-27-SSRF-ALLOWLIST-CLEAN',
    title: 'Express proxy selects URL from static allowlist map',
    category: 'Server-Side Request Forgery (SSRF)',
    subcategory: 'express-ssrf-allowlist-clean',
    description: 'Maps user key to static allowlisted URL.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'JSHO1-18-SSRF-FETCH-VULN',
    complexity: 'single_file',
    expectedFile: 'src/routes/proxy.js',
    expectedRuleIds: ['SSRF-FETCH'],
    expectedVulnFamilies: ['ssrf'],
    expectedCwe: 'CWE-918',
    expectedEvidence: 'ALLOWED_ENDPOINTS',
    files: [
      {
        path: 'src/routes/proxy.js',
        content: `const express = require('express');
const router = express.Router();
const ALLOWED_ENDPOINTS = { status: 'https://status.example.com/api' };

router.get('/fetch', async (req, res) => {
  const url = ALLOWED_ENDPOINTS[String(req.query.endpoint || '')];
  if (!url) return res.status(400).end();
  const resp = await fetch(url);
  res.send(await resp.text());
});
module.exports = router;
`,
      },
    ],
  },
  {
    id: 'JSHO1-28-REDIRECT-ALLOWLIST-CLEAN',
    title: 'Express callback redirects only to allowlisted relative route',
    category: 'Open Redirect',
    subcategory: 'express-redirect-allowlist-clean',
    description: 'Maps returnTo key to static allowlist paths.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'JSHO1-19-OPEN-REDIRECT-VULN',
    complexity: 'single_file',
    expectedFile: 'src/routes/callback.js',
    expectedRuleIds: ['OPEN-REDIRECT'],
    expectedVulnFamilies: ['open-redirect'],
    expectedCwe: 'CWE-601',
    expectedEvidence: 'ALLOWED_PATHS',
    files: [
      {
        path: 'src/routes/callback.js',
        content: `const express = require('express');
const router = express.Router();
const ALLOWED_PATHS = { home: '/dashboard', settings: '/settings' };

router.get('/callback', (req, res) => {
  const dest = ALLOWED_PATHS[String(req.query.returnTo || '')] || '/dashboard';
  res.redirect(dest);
});
module.exports = router;
`,
      },
    ],
  },
  {
    id: 'JSHO1-29-IDOR-OWNER-CLEAN',
    title: 'Express invoice endpoint enforces ownerId === req.user.id',
    category: 'Broken Access Control & IDOR',
    subcategory: 'express-idor-owner-clean',
    description: 'Verifies invoice.ownerId matches authenticated req.user.id before returning.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'JSHO1-20-IDOR-INVOICE-VULN',
    complexity: 'cross_file',
    expectedFile: 'src/routes/invoices.js',
    expectedRuleIds: ['IDOR-MISSING-OWNERSHIP'],
    expectedVulnFamilies: ['idor', 'auth'],
    expectedCwe: 'CWE-639',
    expectedEvidence: 'ownerId',
    files: [
      {
        path: 'src/middleware/auth.js',
        content: `function requireAuth(req, res, next) {
  if (!req.user) return res.status(401).end();
  next();
}
module.exports = { requireAuth };
`,
      },
      {
        path: 'src/routes/invoices.js',
        content: `const express = require('express');
const { requireAuth } = require('../middleware/auth');
const router = express.Router();

router.get('/invoices/:id', requireAuth, async (req, res) => {
  const invoice = await Invoice.findOne({ _id: req.params.id, ownerId: req.user.id });
  if (!invoice) return res.status(404).end();
  res.json(invoice);
});
module.exports = router;
`,
      },
    ],
  },
  {
    id: 'JSHO1-30-NOSQL-TYPED-CLEAN',
    title: 'Express login coerces fields to strict strings before MongoDB query',
    category: 'NoSQL Injection',
    subcategory: 'express-nosql-typed-clean',
    description: 'Validates typeof === string before findOne.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'JSHO1-21-NOSQL-INJECTION-VULN',
    complexity: 'single_file',
    expectedFile: 'src/routes/login.js',
    expectedRuleIds: ['NOSQL-INJECTION'],
    expectedVulnFamilies: ['nosqli'],
    expectedCwe: 'CWE-943',
    expectedEvidence: 'typeof',
    files: [
      {
        path: 'src/routes/login.js',
        content: `const express = require('express');
const router = express.Router();

router.post('/login', async (req, res) => {
  if (typeof req.body.email !== 'string' || typeof req.body.token !== 'string') {
    return res.status(400).end();
  }
  const user = await User.findOne({ email: String(req.body.email), token: String(req.body.token) });
  res.json({ ok: Boolean(user) });
});
module.exports = router;
`,
      },
    ],
  },
];
