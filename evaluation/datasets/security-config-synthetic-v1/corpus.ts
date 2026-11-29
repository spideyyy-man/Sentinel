/**
 * Phase 11 — Contextual Security Configuration & Regression Development Corpus
 * (`security-config-synthetic-v1`).
 *
 * 28 multi-file applications (14 vulnerable + 14 clean controls) across:
 *   - Python Django/Flask/FastAPI contextual security configuration
 *   - Cross-file base -> dev / prod configuration override resolution
 *   - JavaScript / TypeScript Express contextual security configuration
 *   - Django template event-handler XSS & |escapejs controls
 *   - Open redirect partial vs complete URL validation controls
 */

import type { SyntheticFixtureCase } from '../../types';

export const SECURITY_CONFIG_SYNTHETIC_V1_CORPUS: SyntheticFixtureCase[] = [
  // ============================================================================
  // A. PYTHON CONTEXTUAL CONFIG — CROSS-FILE INHERITANCE & ENVIRONMENT AWARENESS
  // ============================================================================
  {
    id: 'CFG-PY-01-BASE-PROD-DEBUG-INHERITED-VULN',
    title: 'Django prod.py inherits DEBUG=True from base.py without overriding',
    category: 'Security Misconfiguration',
    subcategory: 'django-cross-file-debug-inherited',
    description: 'settings/base.py sets DEBUG = True and settings/prod.py imports * without setting DEBUG = False.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'CFG-PY-02-BASE-PROD-DEBUG-OVERRIDDEN-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'settings/prod.py',
    expectedRuleIds: ['CFG-CTX-DEBUG', 'PY-INSECURE-CONFIG'],
    expectedVulnFamilies: ['config'],
    expectedCwe: 'CWE-489',
    expectedEvidence: 'DEBUG = True',
    files: [
      {
        path: 'settings/base.py',
        content: `import os
DEBUG = True
SECRET_KEY = os.environ["DJANGO_SECRET"]
ALLOWED_HOSTS = ["app.example.com"]
`,
      },
      {
        path: 'settings/prod.py',
        content: `from .base import *
SECURE_SSL_REDIRECT = True
SESSION_COOKIE_SECURE = True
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
    id: 'CFG-PY-02-BASE-PROD-DEBUG-OVERRIDDEN-CLEAN',
    title: 'Django prod.py safely overrides DEBUG=False from base.py',
    category: 'Security Misconfiguration',
    subcategory: 'django-cross-file-debug-overridden',
    description: 'settings/base.py has DEBUG=True for local dev, but settings/prod.py explicitly overrides DEBUG=False and hardens cookies/hosts.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'CFG-PY-01-BASE-PROD-DEBUG-INHERITED-VULN',
    complexity: 'cross_file',
    expectedFile: 'settings/prod.py',
    expectedRuleIds: ['CFG-CTX-DEBUG', 'PY-INSECURE-CONFIG'],
    expectedVulnFamilies: ['config'],
    expectedCwe: 'CWE-489',
    expectedEvidence: 'DEBUG = False',
    files: [
      {
        path: 'settings/base.py',
        content: `import os
DEBUG = True
SECRET_KEY = os.environ["DJANGO_SECRET"]
`,
      },
      {
        path: 'settings/prod.py',
        content: `from .base import *
DEBUG = False
ALLOWED_HOSTS = ["app.example.com"]
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
CSRF_COOKIE_SECURE = True
SECURE_SSL_REDIRECT = True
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
    id: 'CFG-PY-03-DEV-ONLY-DEBUG-CLEAN',
    title: 'Django dev.py with DEBUG=True while prod.py sets DEBUG=False',
    category: 'Security Misconfiguration',
    subcategory: 'django-dev-only-debug',
    description: 'Development-only settings file enables DEBUG=True while production settings keep DEBUG=False.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'CFG-PY-01-BASE-PROD-DEBUG-INHERITED-VULN',
    complexity: 'cross_file',
    expectedFile: 'settings/dev.py',
    expectedRuleIds: ['CFG-CTX-DEBUG', 'PY-INSECURE-CONFIG'],
    expectedVulnFamilies: ['config'],
    expectedCwe: 'CWE-489',
    expectedEvidence: 'DEBUG = True',
    files: [
      {
        path: 'settings/dev.py',
        content: `import os
DEBUG = True
SECRET_KEY = os.environ.get("DEV_SECRET", "changeme-dev-only")
ALLOWED_HOSTS = ["localhost", "127.0.0.1"]
`,
      },
      {
        path: 'settings/prod.py',
        content: `import os
DEBUG = False
SECRET_KEY = os.environ["DJANGO_SECRET"]
ALLOWED_HOSTS = ["shop.example.com"]
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
CSRF_COOKIE_SECURE = True
`,
      },
    ],
  },
  {
    id: 'CFG-PY-04-SECRET-HARDCODED-FALLBACK-VULN',
    title: 'Django production settings uses hardcoded SECRET_KEY fallback',
    category: 'Hardcoded Secrets & Credentials',
    subcategory: 'django-secret-fallback',
    description: 'Production settings falls back to a static hardcoded string when DJANGO_SECRET_KEY env var is missing.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'CFG-PY-05-SECRET-ENV-REQUIRED-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'config/prod.py',
    expectedRuleIds: ['CFG-CTX-SECRET', 'SECRET-GENERIC'],
    expectedVulnFamilies: ['secrets', 'config'],
    expectedCwe: 'CWE-798',
    expectedEvidence: 'SECRET_KEY = os.environ.get',
    files: [
      {
        path: 'config/prod.py',
        content: `import os
DEBUG = False
SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "prod-live-signing-secret-99887766aabb")
ALLOWED_HOSTS = ["portal.example.com"]
SESSION_COOKIE_SECURE = True
`,
      },
      {
        path: 'wsgi.py',
        content: `import os
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.prod")
`,
      },
    ],
  },
  {
    id: 'CFG-PY-05-SECRET-ENV-REQUIRED-CLEAN',
    title: 'Django production settings requires SECRET_KEY from environment without fallback',
    category: 'Hardcoded Secrets & Credentials',
    subcategory: 'django-secret-env-clean',
    description: 'Production settings reads SECRET_KEY strictly from os.environ and test/example file uses placeholder.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'CFG-PY-04-SECRET-HARDCODED-FALLBACK-VULN',
    complexity: 'multi_file',
    expectedFile: 'config/prod.py',
    expectedRuleIds: ['CFG-CTX-SECRET', 'SECRET-GENERIC'],
    expectedVulnFamilies: ['secrets', 'config'],
    expectedCwe: 'CWE-798',
    expectedEvidence: 'os.environ["DJANGO_SECRET_KEY"]',
    files: [
      {
        path: 'config/prod.py',
        content: `import os
DEBUG = False
SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
ALLOWED_HOSTS = ["portal.example.com"]
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
CSRF_COOKIE_SECURE = True
`,
      },
      {
        path: '.env.example',
        content: `DJANGO_SECRET_KEY=REPLACE_ME_IN_PRODUCTION
`,
      },
    ],
  },
  {
    id: 'CFG-PY-06-FASTAPI-CORS-WILDCARD-CREDS-VULN',
    title: 'FastAPI CORSMiddleware allows wildcard origin with credentials',
    category: 'Security Misconfiguration',
    subcategory: 'fastapi-cors-wildcard-creds',
    description: 'FastAPI app configures CORSMiddleware with allow_origins=["*"] and allow_credentials=True.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'CFG-PY-07-FASTAPI-CORS-ALLOWLIST-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'app/main.py',
    expectedRuleIds: ['CFG-CTX-CORS', 'PY-INSECURE-CONFIG'],
    expectedVulnFamilies: ['config', 'cors'],
    expectedCwe: 'CWE-942',
    expectedEvidence: 'allow_origins=["*"]',
    files: [
      {
        path: 'app/main.py',
        content: `from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/health")
def health():
    return {"ok": True}
`,
      },
      {
        path: 'requirements.txt',
        content: `fastapi==0.111.0\nuvicorn==0.30.0\n`,
      },
    ],
  },
  {
    id: 'CFG-PY-07-FASTAPI-CORS-ALLOWLIST-CLEAN',
    title: 'FastAPI CORSMiddleware restricts origins to explicit HTTPS allowlist',
    category: 'Security Misconfiguration',
    subcategory: 'fastapi-cors-allowlist-clean',
    description: 'FastAPI app configures CORSMiddleware with explicit trusted origin and allow_credentials=True.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'CFG-PY-06-FASTAPI-CORS-WILDCARD-CREDS-VULN',
    complexity: 'multi_file',
    expectedFile: 'app/main.py',
    expectedRuleIds: ['CFG-CTX-CORS', 'PY-INSECURE-CONFIG'],
    expectedVulnFamilies: ['config', 'cors'],
    expectedCwe: 'CWE-942',
    expectedEvidence: 'https://portal.example.com',
    files: [
      {
        path: 'app/main.py',
        content: `from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://portal.example.com"],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)

@app.get("/health")
def health():
    return {"ok": True}
`,
      },
      {
        path: 'requirements.txt',
        content: `fastapi==0.111.0\nuvicorn==0.30.0\n`,
      },
    ],
  },
  {
    id: 'CFG-PY-08-DJANGO-COOKIE-INSECURE-VULN',
    title: 'Django production disables SESSION_COOKIE_HTTPONLY and SESSION_COOKIE_SECURE',
    category: 'Security Misconfiguration',
    subcategory: 'django-cookie-insecure',
    description: 'Django production settings explicitly disables HttpOnly and Secure flags on session cookies.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'CFG-PY-09-DJANGO-COOKIE-HARDENED-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'project/settings_prod.py',
    expectedRuleIds: ['CFG-CTX-COOKIE', 'PY-INSECURE-CONFIG'],
    expectedVulnFamilies: ['config'],
    expectedCwe: 'CWE-614',
    expectedEvidence: 'SESSION_COOKIE_HTTPONLY = False',
    files: [
      {
        path: 'project/settings_prod.py',
        content: `import os
DEBUG = False
SECRET_KEY = os.environ["DJANGO_SECRET"]
ALLOWED_HOSTS = ["billing.example.com"]
SESSION_COOKIE_SECURE = False
SESSION_COOKIE_HTTPONLY = False
SESSION_COOKIE_SAMESITE = "None"
`,
      },
      {
        path: 'project/wsgi.py',
        content: `import os
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "project.settings_prod")
`,
      },
    ],
  },
  {
    id: 'CFG-PY-09-DJANGO-COOKIE-HARDENED-CLEAN',
    title: 'Django production enforces Secure, HttpOnly, and Lax session cookies',
    category: 'Security Misconfiguration',
    subcategory: 'django-cookie-hardened-clean',
    description: 'Django production settings sets Secure, HttpOnly, SameSite=Lax on session and CSRF cookies.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'CFG-PY-08-DJANGO-COOKIE-INSECURE-VULN',
    complexity: 'multi_file',
    expectedFile: 'project/settings_prod.py',
    expectedRuleIds: ['CFG-CTX-COOKIE', 'PY-INSECURE-CONFIG'],
    expectedVulnFamilies: ['config'],
    expectedCwe: 'CWE-614',
    expectedEvidence: 'SESSION_COOKIE_HTTPONLY = True',
    files: [
      {
        path: 'project/settings_prod.py',
        content: `import os
DEBUG = False
SECRET_KEY = os.environ["DJANGO_SECRET"]
ALLOWED_HOSTS = ["billing.example.com"]
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SECURE = True
`,
      },
      {
        path: 'project/wsgi.py',
        content: `import os
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "project.settings_prod")
`,
      },
    ],
  },
  {
    id: 'CFG-PY-10-DJANGO-CSRF-MISSING-VULN',
    title: 'Django production MIDDLEWARE omits CsrfViewMiddleware alongside session auth',
    category: 'Cross-Site Request Forgery (CSRF)',
    subcategory: 'django-csrf-middleware-missing',
    description: 'Django production settings registers SessionMiddleware and AuthenticationMiddleware without CsrfViewMiddleware.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'CFG-PY-11-DJANGO-CSRF-PRESENT-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'portal/settings/prod.py',
    expectedRuleIds: ['CFG-CTX-CSRF'],
    expectedVulnFamilies: ['csrf', 'config'],
    expectedCwe: 'CWE-352',
    expectedEvidence: 'MIDDLEWARE =',
    files: [
      {
        path: 'portal/settings/prod.py',
        content: `import os
DEBUG = False
SECRET_KEY = os.environ["SECRET_KEY"]
ALLOWED_HOSTS = ["portal.example.com"]
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
]
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
`,
      },
      {
        path: 'portal/wsgi.py',
        content: `import os
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "portal.settings.prod")
`,
      },
    ],
  },
  {
    id: 'CFG-PY-11-DJANGO-CSRF-PRESENT-CLEAN',
    title: 'Django production MIDDLEWARE includes SecurityMiddleware and CsrfViewMiddleware in correct order',
    category: 'Cross-Site Request Forgery (CSRF)',
    subcategory: 'django-csrf-middleware-clean',
    description: 'Django production settings properly orders SecurityMiddleware, SessionMiddleware, CsrfViewMiddleware, and AuthenticationMiddleware.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'CFG-PY-10-DJANGO-CSRF-MISSING-VULN',
    complexity: 'multi_file',
    expectedFile: 'portal/settings/prod.py',
    expectedRuleIds: ['CFG-CTX-CSRF'],
    expectedVulnFamilies: ['csrf', 'config'],
    expectedCwe: 'CWE-352',
    expectedEvidence: 'CsrfViewMiddleware',
    files: [
      {
        path: 'portal/settings/prod.py',
        content: `import os
DEBUG = False
SECRET_KEY = os.environ["SECRET_KEY"]
ALLOWED_HOSTS = ["portal.example.com"]
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
]
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
CSRF_COOKIE_SECURE = True
`,
      },
      {
        path: 'portal/wsgi.py',
        content: `import os
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "portal.settings.prod")
`,
      },
    ],
  },

  // ============================================================================
  // B. JAVASCRIPT / TYPESCRIPT EXPRESS CONTEXTUAL CONFIG
  // ============================================================================
  {
    id: 'CFG-JS-01-EXPRESS-CORS-REFLECT-VULN',
    title: 'Express CORS reflects arbitrary request Origin with credentials enabled',
    category: 'Security Misconfiguration',
    subcategory: 'express-cors-origin-reflection',
    description: 'Express cors() middleware sets origin: true alongside credentials: true in production.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'CFG-JS-02-EXPRESS-CORS-ALLOWLIST-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'src/server.js',
    expectedRuleIds: ['CFG-CTX-CORS', 'CORS-WILDCARD-CREDS'],
    expectedVulnFamilies: ['config', 'cors'],
    expectedCwe: 'CWE-942',
    expectedEvidence: 'origin: true',
    files: [
      {
        path: 'package.json',
        content: `{"name":"api-cors-vuln","dependencies":{"express":"4.19.2","cors":"2.8.5"}}`,
      },
      {
        path: 'src/server.js',
        content: `const express = require('express');
const cors = require('cors');
const app = express();
app.use(cors({ origin: true, credentials: true }));
app.get('/api/profile', (req, res) => res.json({ ok: true }));
module.exports = app;
`,
      },
    ],
  },
  {
    id: 'CFG-JS-02-EXPRESS-CORS-ALLOWLIST-CLEAN',
    title: 'Express CORS enforces strict origin allowlist with helmet and disabled x-powered-by',
    category: 'Security Misconfiguration',
    subcategory: 'express-cors-allowlist-clean',
    description: 'Express app uses explicit trusted origin allowlist, helmet(), and app.disable("x-powered-by").',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'CFG-JS-01-EXPRESS-CORS-REFLECT-VULN',
    complexity: 'multi_file',
    expectedFile: 'src/server.js',
    expectedRuleIds: ['CFG-CTX-CORS'],
    expectedVulnFamilies: ['config', 'cors'],
    expectedCwe: 'CWE-942',
    expectedEvidence: 'https://app.example.com',
    files: [
      {
        path: 'package.json',
        content: `{"name":"api-cors-clean","dependencies":{"express":"4.19.2","cors":"2.8.5","helmet":"7.1.0"}}`,
      },
      {
        path: 'src/server.js',
        content: `const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const app = express();
app.disable('x-powered-by');
app.use(helmet());
app.use(cors({ origin: ['https://app.example.com'], credentials: true }));
app.get('/api/profile', (req, res) => res.json({ ok: true }));
module.exports = app;
`,
      },
    ],
  },
  {
    id: 'CFG-JS-03-EXPRESS-CORS-ENDSWITH-BYPASS-VULN',
    title: 'Express custom CORS origin callback uses bypassable endsWith check',
    category: 'Security Misconfiguration',
    subcategory: 'express-cors-endswith-bypass',
    description: 'Express cors origin validator uses origin.endsWith("trusted.com") allowing eviltrusted.com bypass.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'CFG-JS-02-EXPRESS-CORS-ALLOWLIST-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'src/corsConfig.js',
    expectedRuleIds: ['CFG-CTX-CORS'],
    expectedVulnFamilies: ['config', 'cors'],
    expectedCwe: 'CWE-942',
    expectedEvidence: 'endsWith',
    files: [
      {
        path: 'package.json',
        content: `{"name":"api-cors-endswith","dependencies":{"express":"4.19.2","cors":"2.8.5"}}`,
      },
      {
        path: 'src/corsConfig.js',
        content: `const cors = require('cors');
const corsMiddleware = cors({
  origin: (origin, cb) => {
    if (!origin || origin.endsWith('trusted.com')) {
      return cb(null, true);
    }
    cb(new Error('Not allowed'));
  },
  credentials: true,
});
module.exports = { corsMiddleware };
`,
      },
    ],
  },
  {
    id: 'CFG-JS-04-EXPRESS-TRUST-PROXY-TRUE-VULN',
    title: 'Express sets trust proxy to boolean true (spoofable X-Forwarded-For)',
    category: 'Security Misconfiguration',
    subcategory: 'express-trust-proxy-true',
    description: 'Express app calls app.set("trust proxy", true) allowing arbitrary client IP spoofing.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'CFG-JS-05-EXPRESS-TRUST-PROXY-HOP-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'src/app.js',
    expectedRuleIds: ['CFG-CTX-PROXY'],
    expectedVulnFamilies: ['config'],
    expectedCwe: 'CWE-348',
    expectedEvidence: "app.set('trust proxy', true)",
    files: [
      {
        path: 'package.json',
        content: `{"name":"api-proxy-vuln","dependencies":{"express":"4.19.2","helmet":"7.1.0"}}`,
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
    id: 'CFG-JS-05-EXPRESS-TRUST-PROXY-HOP-CLEAN',
    title: 'Express sets trust proxy to explicit single hop count (1)',
    category: 'Security Misconfiguration',
    subcategory: 'express-trust-proxy-hop-clean',
    description: 'Express app safely trusts only 1 upstream reverse proxy hop.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'CFG-JS-04-EXPRESS-TRUST-PROXY-TRUE-VULN',
    complexity: 'multi_file',
    expectedFile: 'src/app.js',
    expectedRuleIds: ['CFG-CTX-PROXY'],
    expectedVulnFamilies: ['config'],
    expectedCwe: 'CWE-348',
    expectedEvidence: "app.set('trust proxy', 1)",
    files: [
      {
        path: 'package.json',
        content: `{"name":"api-proxy-clean","dependencies":{"express":"4.19.2","helmet":"7.1.0"}}`,
      },
      {
        path: 'src/app.js',
        content: `const express = require('express');
const helmet = require('helmet');
const app = express();
app.disable('x-powered-by');
app.use(helmet());
app.set('trust proxy', 1);
app.get('/health', (_req, res) => res.json({ ok: true }));
module.exports = app;
`,
      },
    ],
  },
  {
    id: 'CFG-JS-06-EXPRESS-SESSION-COOKIE-INSECURE-VULN',
    title: 'Express session cookie disables httpOnly and secure flags',
    category: 'Security Misconfiguration',
    subcategory: 'express-cookie-insecure',
    description: 'Express session configuration sets httpOnly: false and secure: false.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'CFG-JS-07-EXPRESS-SESSION-COOKIE-HARDENED-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'src/session.js',
    expectedRuleIds: ['CFG-CTX-COOKIE', 'INSECURE-COOKIE'],
    expectedVulnFamilies: ['config'],
    expectedCwe: 'CWE-614',
    expectedEvidence: 'httpOnly: false',
    files: [
      {
        path: 'package.json',
        content: `{"name":"api-cookie-vuln","dependencies":{"express":"4.19.2","express-session":"1.18.0"}}`,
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
    secure: false,
    sameSite: 'none',
  },
});
`,
      },
    ],
  },
  {
    id: 'CFG-JS-07-EXPRESS-SESSION-COOKIE-HARDENED-CLEAN',
    title: 'Express session cookie enforces httpOnly, secure, and sameSite lax',
    category: 'Security Misconfiguration',
    subcategory: 'express-cookie-hardened-clean',
    description: 'Express session reads secret from environment and sets hardened cookie attributes.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'CFG-JS-06-EXPRESS-SESSION-COOKIE-INSECURE-VULN',
    complexity: 'multi_file',
    expectedFile: 'src/session.js',
    expectedRuleIds: ['CFG-CTX-COOKIE', 'INSECURE-COOKIE'],
    expectedVulnFamilies: ['config'],
    expectedCwe: 'CWE-614',
    expectedEvidence: 'httpOnly: true',
    files: [
      {
        path: 'package.json',
        content: `{"name":"api-cookie-clean","dependencies":{"express":"4.19.2","express-session":"1.18.0"}}`,
      },
      {
        path: 'src/session.js',
        content: `const session = require('express-session');
if (!process.env.SESSION_SECRET) throw new Error('SESSION_SECRET required');
module.exports = session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: true,
    sameSite: 'lax',
  },
});
`,
      },
    ],
  },
  {
    id: 'CFG-JS-08-EXPRESS-SECRET-FALLBACK-VULN',
    title: 'Express production config uses hardcoded JWT secret fallback',
    category: 'Hardcoded Secrets & Credentials',
    subcategory: 'express-secret-fallback',
    description: 'Express production config falls back to hardcoded string when JWT_SECRET is unset.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'CFG-JS-09-EXPRESS-SECRET-ENV-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'src/config/prod.js',
    expectedRuleIds: ['CFG-CTX-SECRET', 'SECRET-GENERIC'],
    expectedVulnFamilies: ['secrets', 'config'],
    expectedCwe: 'CWE-798',
    expectedEvidence: 'JWT_SECRET',
    files: [
      {
        path: 'package.json',
        content: `{"name":"api-secret-vuln","dependencies":{"express":"4.19.2"}}`,
      },
      {
        path: 'src/config/prod.js',
        content: `module.exports = {
  env: 'production',
  jwtSecret: process.env.JWT_SECRET || 'prod-jwt-signing-fallback-key-991122',
};
`,
      },
    ],
  },
  {
    id: 'CFG-JS-09-EXPRESS-SECRET-ENV-CLEAN',
    title: 'Express production config requires JWT_SECRET from environment with fail-closed check',
    category: 'Hardcoded Secrets & Credentials',
    subcategory: 'express-secret-env-clean',
    description: 'Express production config throws on startup if JWT_SECRET is absent.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'CFG-JS-08-EXPRESS-SECRET-FALLBACK-VULN',
    complexity: 'multi_file',
    expectedFile: 'src/config/prod.js',
    expectedRuleIds: ['CFG-CTX-SECRET', 'SECRET-GENERIC'],
    expectedVulnFamilies: ['secrets', 'config'],
    expectedCwe: 'CWE-798',
    expectedEvidence: 'process.env.JWT_SECRET',
    files: [
      {
        path: 'package.json',
        content: `{"name":"api-secret-clean","dependencies":{"express":"4.19.2"}}`,
      },
      {
        path: 'src/config/prod.js',
        content: `if (!process.env.JWT_SECRET) {
  throw new Error('JWT_SECRET must be set in production');
}
module.exports = {
  env: 'production',
  jwtSecret: process.env.JWT_SECRET,
};
`,
      },
    ],
  },
  {
    id: 'CFG-JS-10-EXPRESS-MIDDLEWARE-ORDER-VULN',
    title: 'Express registers helmet() after route handlers (headers omitted on routes)',
    category: 'Security Misconfiguration',
    subcategory: 'express-middleware-order',
    description: 'Express app mounts API routes before calling app.use(helmet()), leaving API responses unprotected.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'CFG-JS-02-EXPRESS-CORS-ALLOWLIST-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'src/app.js',
    expectedRuleIds: ['CFG-CTX-MIDDLEWARE'],
    expectedVulnFamilies: ['config'],
    expectedCwe: 'CWE-693',
    expectedEvidence: 'app.use(helmet())',
    files: [
      {
        path: 'package.json',
        content: `{"name":"api-mw-order","dependencies":{"express":"4.19.2","helmet":"7.1.0"}}`,
      },
      {
        path: 'src/app.js',
        content: `const express = require('express');
const helmet = require('helmet');
const app = express();
app.disable('x-powered-by');
app.get('/api/items', (_req, res) => res.json({ items: [] }));
app.use(helmet());
module.exports = app;
`,
      },
    ],
  },

  // ============================================================================
  // C. PHASE 11 REGRESSION PAIRS: DJANGO EVENT-HANDLER XSS & PARTIAL REDIRECT
  // ============================================================================
  {
    id: 'REG-P11-01-DJANGO-EVENT-HANDLER-QUOTED-VULN',
    title: 'Django template interpolates untrusted variable inside quoted JS string in onclick handler',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'django-event-handler-quoted-js',
    description: 'Django view renders untrusted item_name into onclick="trackItem(\'{{ item_name }}\')" without |escapejs.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'REG-P11-02-DJANGO-EVENT-HANDLER-ESCAPEJS-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'templates/product.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: 'onclick="trackItem',
    files: [
      {
        path: 'shop/views.py',
        content: `from django.shortcuts import render

def product_detail(request):
    item_name = request.GET.get("item", "widget")
    return render(request, "product.html", {"item_name": item_name})
`,
      },
      {
        path: 'templates/product.html',
        content: `<html><body>
<button onclick="trackItem('{{ item_name }}')">Buy</button>
</body></html>
`,
      },
    ],
  },
  {
    id: 'REG-P11-02-DJANGO-EVENT-HANDLER-ESCAPEJS-CLEAN',
    title: 'Django template uses |escapejs inside quoted JS string in onclick handler',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'django-event-handler-escapejs-clean',
    description: 'Django template properly escapes untrusted item_name with |escapejs inside onclick JS string literal.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'REG-P11-01-DJANGO-EVENT-HANDLER-QUOTED-VULN',
    complexity: 'cross_file',
    expectedFile: 'templates/product.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: '{{ item_name|escapejs }}',
    files: [
      {
        path: 'shop/views.py',
        content: `from django.shortcuts import render

def product_detail(request):
    item_name = request.GET.get("item", "widget")
    return render(request, "product.html", {"item_name": item_name})
`,
      },
      {
        path: 'templates/product.html',
        content: `<html><body>
<button onclick="trackItem('{{ item_name|escapejs }}')">Buy</button>
</body></html>
`,
      },
    ],
  },
  {
    id: 'REG-P11-03-DJANGO-EVENT-HANDLER-UNQUOTED-VULN',
    title: 'Django template interpolates untrusted variable in unquoted onfocus event handler',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'django-event-handler-unquoted',
    description: 'Django view passes query parameter into unquoted onfocus=logFocus({{ tab_id }}).',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'REG-P11-04-DJANGO-DATA-ATTR-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'templates/tabs.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: 'onfocus=logFocus',
    files: [
      {
        path: 'ui/views.py',
        content: `from django.shortcuts import render

def tabs_view(request):
    tab_id = request.GET.get("tab", "home")
    return render(request, "tabs.html", {"tab_id": tab_id})
`,
      },
      {
        path: 'templates/tabs.html',
        content: `<html><body>
<div onfocus=logFocus({{ tab_id }})>Panel</div>
</body></html>
`,
      },
    ],
  },
  {
    id: 'REG-P11-04-DJANGO-DATA-ATTR-CLEAN',
    title: 'Django template passes untrusted value safely via quoted data-item attribute',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'django-data-attr-clean',
    description: 'Django template uses a standard quoted data-tab attribute instead of inline JS event handler.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'REG-P11-03-DJANGO-EVENT-HANDLER-UNQUOTED-VULN',
    complexity: 'cross_file',
    expectedFile: 'templates/tabs.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: 'data-tab="{{ tab_id }}"',
    files: [
      {
        path: 'ui/views.py',
        content: `from django.shortcuts import render

def tabs_view(request):
    tab_id = request.GET.get("tab", "home")
    return render(request, "tabs.html", {"tab_id": tab_id})
`,
      },
      {
        path: 'templates/tabs.html',
        content: `<html><body>
<button data-tab="{{ tab_id }}" class="tab-btn">Open</button>
</body></html>
`,
      },
    ],
  },
  {
    id: 'REG-P11-05-FLASK-REDIRECT-NETLOC-ONLY-VULN',
    title: 'Flask login redirect checks only urlsplit().netloc (Needs Review edge case)',
    category: 'Open Redirect',
    subcategory: 'flask-redirect-netloc-only',
    description: 'Flask login route rejects non-empty urlsplit(next_page).netloc but does not reject backslashes or non-empty schemes.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'REG-P11-06-FLASK-REDIRECT-FULL-GUARD-CLEAN',
    complexity: 'single_file',
    expectedFile: 'auth/routes.py',
    expectedRuleIds: ['PY-OPEN-REDIRECT'],
    expectedVulnFamilies: ['open-redirect'],
    expectedCwe: 'CWE-601',
    expectedEvidence: 'redirect(next_page)',
    files: [
      {
        path: 'auth/routes.py',
        content: `from urllib.parse import urlsplit
from flask import Blueprint, request, redirect, url_for

bp = Blueprint("auth", __name__)

@bp.post("/login")
def login():
    next_page = request.args.get("next")
    if not next_page or urlsplit(next_page).netloc != "":
        next_page = url_for("main.index")
    return redirect(next_page)
`,
      },
    ],
  },
  {
    id: 'REG-P11-06-FLASK-REDIRECT-FULL-GUARD-CLEAN',
    title: 'Flask login redirect validates netloc, scheme, and backslash normalization',
    category: 'Open Redirect',
    subcategory: 'flask-redirect-full-guard-clean',
    description: 'Flask login route validates netloc, scheme, and rejects backslashes before redirecting.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'REG-P11-05-FLASK-REDIRECT-NETLOC-ONLY-VULN',
    complexity: 'single_file',
    expectedFile: 'auth/routes.py',
    expectedRuleIds: ['PY-OPEN-REDIRECT'],
    expectedVulnFamilies: ['open-redirect'],
    expectedCwe: 'CWE-601',
    expectedEvidence: 'urlsplit(next_page).scheme',
    files: [
      {
        path: 'auth/routes.py',
        content: `from urllib.parse import urlsplit
from flask import Blueprint, request, redirect, url_for

bp = Blueprint("auth", __name__)

@bp.post("/login")
def login():
    next_page = request.args.get("next", "")
    parsed = urlsplit(next_page)
    if not next_page or parsed.netloc != "" or parsed.scheme != "" or "\\\\" in next_page:
        next_page = url_for("main.index")
    return redirect(next_page)
`,
      },
    ],
  },
  {
    id: 'REG-P11-07-DJANGO-EVENT-HANDLER-NESTED-DOUBLE-QUOTE-VULN',
    title: 'Django template interpolates untrusted value inside single-quoted onerror handler with double-quoted JS string',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'django-event-handler-nested-quotes',
    description: 'Django view passes untrusted fallback_msg into onerror=\'reportErr("{{ fallback_msg }}")\' without |escapejs.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'REG-P11-08-JINJA-EVENT-HANDLER-TOJSON-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'templates/avatar.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: 'onerror=',
    files: [
      {
        path: 'profiles/views.py',
        content: `from django.shortcuts import render

def avatar(request):
    fallback_msg = request.GET.get("msg", "missing")
    return render(request, "avatar.html", {"fallback_msg": fallback_msg})
`,
      },
      {
        path: 'templates/avatar.html',
        content: `<html><body>
<img src="/static/img.png" onerror='reportErr("{{ fallback_msg }}")'>
</body></html>
`,
      },
    ],
  },
  {
    id: 'REG-P11-08-JINJA-EVENT-HANDLER-TOJSON-CLEAN',
    title: 'Flask Jinja2 template uses |tojson safely inside data attribute',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja-tojson-clean',
    description: 'Flask route passes user label safely via |tojson into HTML attribute.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'REG-P11-07-DJANGO-EVENT-HANDLER-NESTED-DOUBLE-QUOTE-VULN',
    complexity: 'cross_file',
    expectedFile: 'templates/card.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: '{{ label|tojson }}',
    files: [
      {
        path: 'cards/routes.py',
        content: `from flask import Flask, request, render_template
app = Flask(__name__)

@app.get("/card")
def card():
    label = request.args.get("label", "default")
    return render_template("card.html", label=label)
`,
      },
      {
        path: 'templates/card.html',
        content: `<html><body>
<div data-label='{{ label|tojson }}'>Card</div>
</body></html>
`,
      },
    ],
  },
];
