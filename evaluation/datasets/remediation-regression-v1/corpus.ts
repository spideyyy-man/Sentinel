/**
 * Phase 11 — Verified Remediation Regression Dataset (`remediation-regression-v1`).
 *
 * Covers all 6 authoritative verification statuses plus auto-patch vs structural-refactor
 * honesty checks across Python and JavaScript/TypeScript:
 *   1. Verified Fixed (Python DEBUG, Python cookie, Python XML XXE, Python event-handler XSS,
 *      JS Express trust proxy, JS Express CORS, JS Express cookie)
 *   2. Finding Still Present (no-op / ineffective patch)
 *   3. Partially Fixed (fixes 1 of 2 related findings in same file)
 *   4. New Security Issue Introduced (fix removes target issue but introduces a new vulnerability)
 *   5. Verification Incomplete (anti-cheat guard: patch introduces syntax error / parser failure)
 *   6. Unable to Verify (strict approval gate: approved === false)
 */

import type { RemediationVerificationStatus } from '../../../shared/types';

export interface RemediationRegressionCase {
  id: string;
  title: string;
  ecosystem: 'python' | 'javascript_typescript';
  category: string;
  expectedStatus: RemediationVerificationStatus;
  /** Whether we expect generateRemediationPlan() to emit an automatic patch proposal */
  useAutoPatch: boolean;
  /** Whether the simulated developer explicitly approves the patch */
  approved: boolean;
  /** Target finding matching hint */
  targetFindingHint: {
    file: string;
    categorySubstr?: string;
    titleSubstr?: string;
  };
  /** Custom manual patch override when testing negative/anti-cheat verification statuses */
  customPatch?: {
    file: string;
    proposedCode: string;
  };
  files: { path: string; content: string }[];
}

export const REMEDIATION_REGRESSION_V1_CASES: RemediationRegressionCase[] = [
  {
    id: 'REM-01-PY-DEBUG-VERIFIED-FIXED',
    title: 'Python Django DEBUG=True -> DEBUG=False auto-patch Verified Fixed',
    ecosystem: 'python',
    category: 'Security Misconfiguration',
    expectedStatus: 'Verified Fixed',
    useAutoPatch: true,
    approved: true,
    targetFindingHint: { file: 'settings/prod.py', titleSubstr: 'debug' },
    files: [
      {
        path: 'settings/prod.py',
        content: `import os
DEBUG = True
SECRET_KEY = os.environ["DJANGO_SECRET"]
ALLOWED_HOSTS = ["app.example.com"]
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
CSRF_COOKIE_SECURE = True
`,
      },
      {
        path: 'wsgi.py',
        content: `import os
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "settings.prod")
`,
      },
    ],
  },
  {
    id: 'REM-02-PY-COOKIE-VERIFIED-FIXED',
    title: 'Python Flask SESSION_COOKIE_HTTPONLY=False -> True auto-patch Verified Fixed',
    ecosystem: 'python',
    category: 'Security Misconfiguration',
    expectedStatus: 'Verified Fixed',
    useAutoPatch: true,
    approved: true,
    targetFindingHint: { file: 'config/prod.py', titleSubstr: 'cookie' },
    files: [
      {
        path: 'config/prod.py',
        content: `import os
DEBUG = False
SECRET_KEY = os.environ["FLASK_SECRET"]
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = False
SESSION_COOKIE_SAMESITE = "Lax"
`,
      },
    ],
  },
  {
    id: 'REM-03-PY-XXE-VERIFIED-FIXED',
    title: 'Python lxml resolve_entities=True -> False auto-patch Verified Fixed',
    ecosystem: 'python',
    category: 'XML External Entity (XXE)',
    expectedStatus: 'Verified Fixed',
    useAutoPatch: true,
    approved: true,
    targetFindingHint: { file: 'services/xml_import.py', titleSubstr: 'xml' },
    files: [
      {
        path: 'services/xml_import.py',
        content: `from flask import Flask, request
from lxml import etree

app = Flask(__name__)

@app.post("/import")
def import_xml():
    raw = request.data
    parser = etree.XMLParser(resolve_entities=True, no_network=False)
    tree = etree.fromstring(raw, parser=parser)
    return {"tag": tree.tag}
`,
      },
    ],
  },
  {
    id: 'REM-04-PY-EVENT-HANDLER-XSS-VERIFIED-FIXED',
    title: 'Django template event-handler XSS -> |escapejs auto-patch Verified Fixed',
    ecosystem: 'python',
    category: 'Cross-Site Scripting (XSS)',
    expectedStatus: 'Verified Fixed',
    useAutoPatch: true,
    approved: true,
    targetFindingHint: { file: 'templates/item.html', titleSubstr: 'xss' },
    files: [
      {
        path: 'shop/views.py',
        content: `from django.shortcuts import render

def item_view(request):
    item_name = request.GET.get("item", "book")
    return render(request, "item.html", {"item_name": item_name})
`,
      },
      {
        path: 'templates/item.html',
        content: `<html><body>
<button onclick="selectItem('{{ item_name }}')">Select</button>
</body></html>
`,
      },
    ],
  },
  {
    id: 'REM-05-JS-TRUST-PROXY-VERIFIED-FIXED',
    title: 'Express trust proxy true -> 1 auto-patch Verified Fixed',
    ecosystem: 'javascript_typescript',
    category: 'Security Misconfiguration',
    expectedStatus: 'Verified Fixed',
    useAutoPatch: true,
    approved: true,
    targetFindingHint: { file: 'src/app.js', titleSubstr: 'proxy' },
    files: [
      {
        path: 'package.json',
        content: `{"name":"rem-proxy","dependencies":{"express":"4.19.2","helmet":"7.1.0"}}`,
      },
      {
        path: 'src/app.js',
        content: `const express = require('express');
const helmet = require('helmet');
const app = express();
app.disable('x-powered-by');
app.use(helmet());
app.set('trust proxy', true);
app.get('/health', (_req, res) => res.json({ ok: true }));
module.exports = app;
`,
      },
    ],
  },
  {
    id: 'REM-06-JS-CORS-VERIFIED-FIXED',
    title: 'Express CORS wildcard + credentials -> env allowlist auto-patch Verified Fixed',
    ecosystem: 'javascript_typescript',
    category: 'Security Misconfiguration',
    expectedStatus: 'Verified Fixed',
    useAutoPatch: true,
    approved: true,
    targetFindingHint: { file: 'src/server.js', titleSubstr: 'cors' },
    files: [
      {
        path: 'package.json',
        content: `{"name":"rem-cors","dependencies":{"express":"4.19.2","cors":"2.8.5","helmet":"7.1.0"}}`,
      },
      {
        path: 'src/server.js',
        content: `const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const app = express();
app.disable('x-powered-by');
app.use(helmet());
app.use(cors({ origin: '*', credentials: true }));
app.get('/health', (_req, res) => res.json({ ok: true }));
module.exports = app;
`,
      },
    ],
  },
  {
    id: 'REM-07-JS-COOKIE-VERIFIED-FIXED',
    title: 'Express cookie httpOnly: false -> true auto-patch Verified Fixed',
    ecosystem: 'javascript_typescript',
    category: 'Security Misconfiguration',
    expectedStatus: 'Verified Fixed',
    useAutoPatch: true,
    approved: true,
    targetFindingHint: { file: 'src/session.js', titleSubstr: 'cookie' },
    files: [
      {
        path: 'package.json',
        content: `{"name":"rem-cookie","dependencies":{"express":"4.19.2","express-session":"1.18.0"}}`,
      },
      {
        path: 'src/session.js',
        content: `const session = require('express-session');
module.exports = session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: false,
    secure: true,
    sameSite: 'lax',
  },
});
`,
      },
    ],
  },
  {
    id: 'REM-08-FINDING-STILL-PRESENT',
    title: 'Ineffective comment-only patch keeps target finding present',
    ecosystem: 'python',
    category: 'Security Misconfiguration',
    expectedStatus: 'Finding Still Present',
    useAutoPatch: false,
    approved: true,
    targetFindingHint: { file: 'settings/prod.py', titleSubstr: 'debug' },
    customPatch: {
      file: 'settings/prod.py',
      proposedCode: `import os
# TODO: disable debug later
DEBUG = True
SECRET_KEY = os.environ["DJANGO_SECRET"]
ALLOWED_HOSTS = ["app.example.com"]
`,
    },
    files: [
      {
        path: 'settings/prod.py',
        content: `import os
DEBUG = True
SECRET_KEY = os.environ["DJANGO_SECRET"]
ALLOWED_HOSTS = ["app.example.com"]
`,
      },
    ],
  },
  {
    id: 'REM-09-PARTIALLY-FIXED',
    title: 'Patch resolves target cookie flag while sibling insecure cookie flag remains in same file',
    ecosystem: 'python',
    category: 'Security Misconfiguration',
    expectedStatus: 'Partially Fixed',
    useAutoPatch: false,
    approved: true,
    targetFindingHint: { file: 'settings/prod.py', titleSubstr: 'cookie' },
    customPatch: {
      file: 'settings/prod.py',
      proposedCode: `import os
DEBUG = False
SECRET_KEY = os.environ["DJANGO_SECRET"]
ALLOWED_HOSTS = ["app.example.com"]
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = False
`,
    },
    files: [
      {
        path: 'settings/prod.py',
        content: `import os
DEBUG = False
SECRET_KEY = os.environ["DJANGO_SECRET"]
ALLOWED_HOSTS = ["app.example.com"]
SESSION_COOKIE_SECURE = False
SESSION_COOKIE_HTTPONLY = False
`,
      },
    ],
  },
  {
    id: 'REM-10-NEW-SECURITY-ISSUE-INTRODUCED',
    title: 'Patch disables DEBUG but introduces hardcoded SECRET_KEY fallback in same file',
    ecosystem: 'python',
    category: 'Security Misconfiguration',
    expectedStatus: 'New Security Issue Introduced',
    useAutoPatch: false,
    approved: true,
    targetFindingHint: { file: 'settings/prod.py', titleSubstr: 'debug' },
    customPatch: {
      file: 'settings/prod.py',
      proposedCode: `import os
DEBUG = False
SECRET_KEY = os.environ.get("DJANGO_SECRET", "hardcoded-prod-signing-secret-99887766")
ALLOWED_HOSTS = ["app.example.com"]
SESSION_COOKIE_SECURE = True
`,
    },
    files: [
      {
        path: 'settings/prod.py',
        content: `import os
DEBUG = True
SECRET_KEY = os.environ["DJANGO_SECRET"]
ALLOWED_HOSTS = ["app.example.com"]
SESSION_COOKIE_SECURE = True
`,
      },
    ],
  },
  {
    id: 'REM-11-VERIFICATION-INCOMPLETE-SYNTAX-ERROR',
    title: 'Anti-cheat guard rejects syntax-breaking patch as Verification Incomplete',
    ecosystem: 'python',
    category: 'Security Misconfiguration',
    expectedStatus: 'Verification Incomplete',
    useAutoPatch: false,
    approved: true,
    targetFindingHint: { file: 'settings/prod.py', titleSubstr: 'debug' },
    customPatch: {
      file: 'settings/prod.py',
      proposedCode: `import os
DEBUG = ((((False
SECRET_KEY = os.environ["DJANGO_SECRET"
`,
    },
    files: [
      {
        path: 'settings/prod.py',
        content: `import os
DEBUG = True
SECRET_KEY = os.environ["DJANGO_SECRET"]
ALLOWED_HOSTS = ["app.example.com"]
`,
      },
    ],
  },
  {
    id: 'REM-12-UNABLE-TO-VERIFY-UNAPPROVED',
    title: 'Strict approval gate refuses verification when approved is false',
    ecosystem: 'javascript_typescript',
    category: 'Security Misconfiguration',
    expectedStatus: 'Unable to Verify',
    useAutoPatch: true,
    approved: false,
    targetFindingHint: { file: 'src/app.js', titleSubstr: 'proxy' },
    files: [
      {
        path: 'package.json',
        content: `{"name":"rem-unapproved","dependencies":{"express":"4.19.2","helmet":"7.1.0"}}`,
      },
      {
        path: 'src/app.js',
        content: `const express = require('express');
const helmet = require('helmet');
const app = express();
app.disable('x-powered-by');
app.use(helmet());
app.set('trust proxy', true);
module.exports = app;
`,
      },
    ],
  },
];
