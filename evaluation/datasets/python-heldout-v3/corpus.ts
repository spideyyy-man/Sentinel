/**
 * Phase 11 — Independent Blind Held-Out Python Corpus (`python-heldout-v3`).
 *
 * GOVERNANCE INVARIANT:
 *   - 40 unseen multi-file realistic Python applications (20 vulnerable + 20 clean controls).
 *   - Frozen with SHA-256 manifest BEFORE single-shot evaluation.
 *   - NEVER inspected for rule tuning or modified after evaluation!
 *   - Covers:
 *       A. Contextual Security Config & Cross-File Overrides (12: 6 vuln, 6 clean)
 *       B. Django Templates & Jinja2 Security including Event Handlers (10: 5 vuln, 5 clean)
 *       C. Python XXE & XML Parser Config (6: 3 vuln, 3 clean)
 *       D. Cross-File SQLi, CMDi, SSRF, Path Traversal, Redirect & IDOR (12: 6 vuln, 6 clean)
 */

import type { SyntheticFixtureCase } from '../../types';

export const PYTHON_HELDOUT_V3_CORPUS: SyntheticFixtureCase[] = [
  // ============================================================================
  // A. CONTEXTUAL SECURITY CONFIG & CROSS-FILE OVERRIDES (12: 6 vuln, 6 clean)
  // ============================================================================
  {
    id: 'PYHO3-01-DJANGO-PROD-INHERITED-DEBUG-VULN',
    title: 'Django production settings inherits DEBUG=True from common.py',
    category: 'Security Misconfiguration',
    subcategory: 'django-inherited-debug',
    description: 'config/common.py enables DEBUG=True and config/production.py imports * without overriding DEBUG.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO3-07-DJANGO-PROD-OVERRIDDEN-DEBUG-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'config/production.py',
    expectedRuleIds: ['CFG-CTX-DEBUG', 'PY-INSECURE-CONFIG'],
    expectedVulnFamilies: ['config'],
    expectedCwe: 'CWE-489',
    expectedEvidence: 'DEBUG',
    files: [
      {
        path: 'config/common.py',
        content: `import os
DEBUG = True
SECRET_KEY = os.environ["APP_SECRET"]
ALLOWED_HOSTS = ["ledger.example.org"]
`,
      },
      {
        path: 'config/production.py',
        content: `from .common import *
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
CSRF_COOKIE_SECURE = True
`,
      },
      {
        path: 'ledger/wsgi.py',
        content: `import os
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.production")
`,
      },
    ],
  },
  {
    id: 'PYHO3-02-FLASK-SECRET-FALLBACK-VULN',
    title: 'Flask production config falls back to hardcoded SECRET_KEY',
    category: 'Hardcoded Secrets & Credentials',
    subcategory: 'flask-secret-fallback',
    description: 'Flask production module uses os.getenv with a real-looking static secret fallback.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO3-08-FLASK-SECRET-ENV-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'billing/prod_config.py',
    expectedRuleIds: ['CFG-CTX-SECRET', 'SECRET-GENERIC'],
    expectedVulnFamilies: ['secrets', 'config'],
    expectedCwe: 'CWE-798',
    expectedEvidence: 'SECRET_KEY',
    files: [
      {
        path: 'billing/prod_config.py',
        content: `import os
DEBUG = False
SECRET_KEY = os.getenv("BILLING_SECRET_KEY", "live_billing_hmac_signing_key_884422")
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
`,
      },
      {
        path: 'billing/app.py',
        content: `from flask import Flask
app = Flask(__name__)
app.config.from_object("billing.prod_config")
`,
      },
    ],
  },
  {
    id: 'PYHO3-03-FASTAPI-CORS-WILDCARD-CREDS-VULN',
    title: 'FastAPI production service enables wildcard CORS with credentials',
    category: 'Security Misconfiguration',
    subcategory: 'fastapi-cors-wildcard',
    description: 'FastAPI CORSMiddleware allows * origin together with allow_credentials=True.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO3-09-FASTAPI-CORS-ALLOWLIST-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'svc/api.py',
    expectedRuleIds: ['CFG-CTX-CORS', 'PY-INSECURE-CONFIG'],
    expectedVulnFamilies: ['config', 'cors'],
    expectedCwe: 'CWE-942',
    expectedEvidence: 'allow_origins',
    files: [
      {
        path: 'svc/api.py',
        content: `from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)
`,
      },
      {
        path: 'requirements.txt',
        content: `fastapi==0.111.0\n`,
      },
    ],
  },
  {
    id: 'PYHO3-04-DJANGO-COOKIE-FLAGS-VULN',
    title: 'Django production disables SESSION_COOKIE_SECURE and SESSION_COOKIE_HTTPONLY',
    category: 'Security Misconfiguration',
    subcategory: 'django-cookie-flags',
    description: 'Production settings explicitly disables secure and httpOnly cookie flags.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO3-10-DJANGO-COOKIE-HARDENED-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'portal/settings_prod.py',
    expectedRuleIds: ['CFG-CTX-COOKIE', 'PY-INSECURE-CONFIG'],
    expectedVulnFamilies: ['config'],
    expectedCwe: 'CWE-614',
    expectedEvidence: 'SESSION_COOKIE_SECURE = False',
    files: [
      {
        path: 'portal/settings_prod.py',
        content: `import os
DEBUG = False
SECRET_KEY = os.environ["PORTAL_SECRET"]
ALLOWED_HOSTS = ["portal.acme.test"]
SESSION_COOKIE_SECURE = False
SESSION_COOKIE_HTTPONLY = False
`,
      },
      {
        path: 'portal/wsgi.py',
        content: `import os
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "portal.settings_prod")
`,
      },
    ],
  },
  {
    id: 'PYHO3-05-DJANGO-ALLOWED-HOSTS-WILDCARD-VULN',
    title: 'Django production configures ALLOWED_HOSTS wildcard',
    category: 'Security Misconfiguration',
    subcategory: 'django-allowed-hosts',
    description: 'Production Django settings permits any Host header via ALLOWED_HOSTS = ["*"].',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO3-11-DJANGO-ALLOWED-HOSTS-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'core/settings/prod.py',
    expectedRuleIds: ['CFG-CTX-HOSTS', 'PY-INSECURE-CONFIG'],
    expectedVulnFamilies: ['config'],
    expectedCwe: 'CWE-644',
    expectedEvidence: 'ALLOWED_HOSTS = ["*"]',
    files: [
      {
        path: 'core/settings/prod.py',
        content: `import os
DEBUG = False
SECRET_KEY = os.environ["CORE_SECRET"]
ALLOWED_HOSTS = ["*"]
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
CSRF_COOKIE_SECURE = True
`,
      },
      {
        path: 'core/wsgi.py',
        content: `import os
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "core.settings.prod")
`,
      },
    ],
  },
  {
    id: 'PYHO3-06-DJANGO-CSRF-OMITTED-VULN',
    title: 'Django production MIDDLEWARE omits CsrfViewMiddleware',
    category: 'Cross-Site Request Forgery (CSRF)',
    subcategory: 'django-csrf-omitted',
    description: 'Session + auth middleware enabled without CsrfViewMiddleware.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO3-12-DJANGO-CSRF-HARDENED-CLEAN',
    complexity: 'multi_file',
    expectedFile: 'adminapp/settings/prod.py',
    expectedRuleIds: ['CFG-CTX-CSRF'],
    expectedVulnFamilies: ['csrf', 'config'],
    expectedCwe: 'CWE-352',
    expectedEvidence: 'MIDDLEWARE',
    files: [
      {
        path: 'adminapp/settings/prod.py',
        content: `import os
DEBUG = False
SECRET_KEY = os.environ["ADMIN_SECRET"]
ALLOWED_HOSTS = ["admin.acme.test"]
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
]
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
`,
      },
      {
        path: 'adminapp/wsgi.py',
        content: `import os
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "adminapp.settings.prod")
`,
      },
    ],
  },
  {
    id: 'PYHO3-07-DJANGO-PROD-OVERRIDDEN-DEBUG-CLEAN',
    title: 'Django production safely overrides DEBUG=False from base.py',
    category: 'Security Misconfiguration',
    subcategory: 'django-overridden-debug-clean',
    description: 'Base sets DEBUG=True for dev, production explicitly overrides DEBUG=False.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO3-01-DJANGO-PROD-INHERITED-DEBUG-VULN',
    complexity: 'cross_file',
    expectedFile: 'config/production.py',
    expectedRuleIds: ['CFG-CTX-DEBUG', 'PY-INSECURE-CONFIG'],
    expectedVulnFamilies: ['config'],
    expectedCwe: 'CWE-489',
    expectedEvidence: 'DEBUG = False',
    files: [
      {
        path: 'config/common.py',
        content: `import os
DEBUG = True
SECRET_KEY = os.environ["APP_SECRET"]
`,
      },
      {
        path: 'config/production.py',
        content: `from .common import *
DEBUG = False
ALLOWED_HOSTS = ["ledger.example.org"]
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
CSRF_COOKIE_SECURE = True
`,
      },
      {
        path: 'ledger/wsgi.py',
        content: `import os
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.production")
`,
      },
    ],
  },
  {
    id: 'PYHO3-08-FLASK-SECRET-ENV-CLEAN',
    title: 'Flask production requires SECRET_KEY from environment with .env.example placeholder',
    category: 'Hardcoded Secrets & Credentials',
    subcategory: 'flask-secret-env-clean',
    description: 'Production reads SECRET_KEY strictly from os.environ; .env.example has placeholder.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO3-02-FLASK-SECRET-FALLBACK-VULN',
    complexity: 'multi_file',
    expectedFile: 'billing/prod_config.py',
    expectedRuleIds: ['CFG-CTX-SECRET', 'SECRET-GENERIC'],
    expectedVulnFamilies: ['secrets', 'config'],
    expectedCwe: 'CWE-798',
    expectedEvidence: 'os.environ["BILLING_SECRET_KEY"]',
    files: [
      {
        path: 'billing/prod_config.py',
        content: `import os
DEBUG = False
SECRET_KEY = os.environ["BILLING_SECRET_KEY"]
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
`,
      },
      {
        path: '.env.example',
        content: `BILLING_SECRET_KEY=CHANGE_ME_BEFORE_DEPLOY\n`,
      },
    ],
  },
  {
    id: 'PYHO3-09-FASTAPI-CORS-ALLOWLIST-CLEAN',
    title: 'FastAPI production restricts CORS to explicit trusted origin',
    category: 'Security Misconfiguration',
    subcategory: 'fastapi-cors-allowlist-clean',
    description: 'CORSMiddleware uses strict allowlist origin.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO3-03-FASTAPI-CORS-WILDCARD-CREDS-VULN',
    complexity: 'multi_file',
    expectedFile: 'svc/api.py',
    expectedRuleIds: ['CFG-CTX-CORS'],
    expectedVulnFamilies: ['config', 'cors'],
    expectedCwe: 'CWE-942',
    expectedEvidence: 'https://console.acme.test',
    files: [
      {
        path: 'svc/api.py',
        content: `from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://console.acme.test"],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization"],
)
`,
      },
      {
        path: 'requirements.txt',
        content: `fastapi==0.111.0\n`,
      },
    ],
  },
  {
    id: 'PYHO3-10-DJANGO-COOKIE-HARDENED-CLEAN',
    title: 'Django production hardens all session and CSRF cookie flags',
    category: 'Security Misconfiguration',
    subcategory: 'django-cookie-hardened-clean',
    description: 'Session and CSRF cookies enforce Secure, HttpOnly, SameSite=Lax.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO3-04-DJANGO-COOKIE-FLAGS-VULN',
    complexity: 'multi_file',
    expectedFile: 'portal/settings_prod.py',
    expectedRuleIds: ['CFG-CTX-COOKIE'],
    expectedVulnFamilies: ['config'],
    expectedCwe: 'CWE-614',
    expectedEvidence: 'SESSION_COOKIE_SECURE = True',
    files: [
      {
        path: 'portal/settings_prod.py',
        content: `import os
DEBUG = False
SECRET_KEY = os.environ["PORTAL_SECRET"]
ALLOWED_HOSTS = ["portal.acme.test"]
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SECURE = True
`,
      },
      {
        path: 'portal/wsgi.py',
        content: `import os
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "portal.settings_prod")
`,
      },
    ],
  },
  {
    id: 'PYHO3-11-DJANGO-ALLOWED-HOSTS-CLEAN',
    title: 'Django production uses explicit ALLOWED_HOSTS list',
    category: 'Security Misconfiguration',
    subcategory: 'django-allowed-hosts-clean',
    description: 'Production sets explicit trusted domains.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO3-05-DJANGO-ALLOWED-HOSTS-WILDCARD-VULN',
    complexity: 'multi_file',
    expectedFile: 'core/settings/prod.py',
    expectedRuleIds: ['CFG-CTX-HOSTS'],
    expectedVulnFamilies: ['config'],
    expectedCwe: 'CWE-644',
    expectedEvidence: 'api.acme.test',
    files: [
      {
        path: 'core/settings/prod.py',
        content: `import os
DEBUG = False
SECRET_KEY = os.environ["CORE_SECRET"]
ALLOWED_HOSTS = ["api.acme.test"]
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
CSRF_COOKIE_SECURE = True
`,
      },
      {
        path: 'core/wsgi.py',
        content: `import os
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "core.settings.prod")
`,
      },
    ],
  },
  {
    id: 'PYHO3-12-DJANGO-CSRF-HARDENED-CLEAN',
    title: 'Django production configures SecurityMiddleware and CsrfViewMiddleware properly',
    category: 'Cross-Site Request Forgery (CSRF)',
    subcategory: 'django-csrf-clean',
    description: 'Full middleware stack with SecurityMiddleware and CsrfViewMiddleware.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO3-06-DJANGO-CSRF-OMITTED-VULN',
    complexity: 'multi_file',
    expectedFile: 'adminapp/settings/prod.py',
    expectedRuleIds: ['CFG-CTX-CSRF'],
    expectedVulnFamilies: ['csrf', 'config'],
    expectedCwe: 'CWE-352',
    expectedEvidence: 'CsrfViewMiddleware',
    files: [
      {
        path: 'adminapp/settings/prod.py',
        content: `import os
DEBUG = False
SECRET_KEY = os.environ["ADMIN_SECRET"]
ALLOWED_HOSTS = ["admin.acme.test"]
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
        path: 'adminapp/wsgi.py',
        content: `import os
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "adminapp.settings.prod")
`,
      },
    ],
  },

  // ============================================================================
  // B. DJANGO TEMPLATES & JINJA2 SECURITY (10: 5 vuln, 5 clean)
  // ============================================================================
  {
    id: 'PYHO3-13-DJANGO-ONCLICK-JS-STRING-VULN',
    title: 'Django template injects user SKU into onclick JS string literal',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'django-onclick-js-string',
    description: 'Django view passes request.GET sku into onclick="addCart(\'{{ sku }}\')" without |escapejs.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO3-18-DJANGO-ONCLICK-ESCAPEJS-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'templates/catalog.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: 'onclick="addCart',
    files: [
      {
        path: 'store/views.py',
        content: `from django.shortcuts import render

def catalog(request):
    sku = request.GET.get("sku", "A1")
    return render(request, "catalog.html", {"sku": sku})
`,
      },
      {
        path: 'templates/catalog.html',
        content: `<html><body>
<button onclick="addCart('{{ sku }}')">Add</button>
</body></html>
`,
      },
    ],
  },
  {
    id: 'PYHO3-14-DJANGO-ONLOAD-UNQUOTED-VULN',
    title: 'Django template interpolates user parameter in unquoted onmouseover handler',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'django-event-unquoted',
    description: 'Untrusted hint reaches onmouseover=showTip({{ hint }}).',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO3-19-DJANGO-DATA-ATTR-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'templates/tooltip.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: 'onmouseover=',
    files: [
      {
        path: 'help/views.py',
        content: `from django.shortcuts import render

def help_page(request):
    hint = request.GET.get("hint", "info")
    return render(request, "tooltip.html", {"hint": hint})
`,
      },
      {
        path: 'templates/tooltip.html',
        content: `<html><body>
<span onmouseover=showTip({{ hint }})>Help</span>
</body></html>
`,
      },
    ],
  },
  {
    id: 'PYHO3-15-JINJA-SAFE-FILTER-VULN',
    title: 'Flask Jinja2 template renders untrusted announcement with |safe',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja-safe-filter',
    description: 'Flask route passes query param banner into {{ banner|safe }}.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO3-20-JINJA-AUTOESCAPED-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'templates/banner.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: '{{ banner|safe }}',
    files: [
      {
        path: 'web/routes.py',
        content: `from flask import Flask, request, render_template
app = Flask(__name__)

@app.get("/banner")
def show_banner():
    banner = request.args.get("msg", "")
    return render_template("banner.html", banner=banner)
`,
      },
      {
        path: 'templates/banner.html',
        content: `<html><body><div class="alert">{{ banner|safe }}</div></body></html>
`,
      },
    ],
  },
  {
    id: 'PYHO3-16-JINJA-HREF-URL-VULN',
    title: 'Flask Jinja2 template binds untrusted URL directly to href attribute',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja-href-xss',
    description: 'Untrusted website query parameter placed into <a href="{{ website }}"> allowing javascript: URI.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO3-21-JINJA-STATIC-HREF-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'templates/link.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: 'href="{{ website }}"',
    files: [
      {
        path: 'web/links.py',
        content: `from flask import Flask, request, render_template
app = Flask(__name__)

@app.get("/go")
def go():
    website = request.args.get("site", "")
    return render_template("link.html", website=website)
`,
      },
      {
        path: 'templates/link.html',
        content: `<html><body><a href="{{ website }}">Continue</a></body></html>
`,
      },
    ],
  },
  {
    id: 'PYHO3-17-JINJA-AUTOESCAPE-OFF-VULN',
    title: 'Jinja2 Environment explicitly disables autoescape',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja-autoescape-off',
    description: 'Custom Jinja2 Environment configured with autoescape=False.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO3-22-JINJA-AUTOESCAPE-ON-CLEAN',
    complexity: 'single_file',
    expectedFile: 'render/engine.py',
    expectedRuleIds: ['PY-TEMPLATE-XSS', 'PY-TEMPLATE-AUTOESCAPE'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: 'autoescape=False',
    files: [
      {
        path: 'render/engine.py',
        content: `from jinja2 import Environment, FileSystemLoader

def build_env():
    return Environment(loader=FileSystemLoader("templates"), autoescape=False)
`,
      },
    ],
  },
  {
    id: 'PYHO3-18-DJANGO-ONCLICK-ESCAPEJS-CLEAN',
    title: 'Django template safely escapes SKU with |escapejs inside onclick JS string',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'django-onclick-escapejs-clean',
    description: 'Uses |escapejs inside quoted JS string literal.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO3-13-DJANGO-ONCLICK-JS-STRING-VULN',
    complexity: 'cross_file',
    expectedFile: 'templates/catalog.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: '{{ sku|escapejs }}',
    files: [
      {
        path: 'store/views.py',
        content: `from django.shortcuts import render

def catalog(request):
    sku = request.GET.get("sku", "A1")
    return render(request, "catalog.html", {"sku": sku})
`,
      },
      {
        path: 'templates/catalog.html',
        content: `<html><body>
<button onclick="addCart('{{ sku|escapejs }}')">Add</button>
</body></html>
`,
      },
    ],
  },
  {
    id: 'PYHO3-19-DJANGO-DATA-ATTR-CLEAN',
    title: 'Django template passes untrusted hint via quoted data attribute',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'django-data-attr-clean',
    description: 'Avoids inline JS event handler by using data-hint attribute.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO3-14-DJANGO-ONLOAD-UNQUOTED-VULN',
    complexity: 'cross_file',
    expectedFile: 'templates/tooltip.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: 'data-hint="{{ hint }}"',
    files: [
      {
        path: 'help/views.py',
        content: `from django.shortcuts import render

def help_page(request):
    hint = request.GET.get("hint", "info")
    return render(request, "tooltip.html", {"hint": hint})
`,
      },
      {
        path: 'templates/tooltip.html',
        content: `<html><body>
<span data-hint="{{ hint }}" class="tooltip-trigger">Help</span>
</body></html>
`,
      },
    ],
  },
  {
    id: 'PYHO3-20-JINJA-AUTOESCAPED-CLEAN',
    title: 'Flask Jinja2 template relies on default HTML autoescaping',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja-autoescaped-clean',
    description: 'Renders {{ banner }} cleanly without |safe.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO3-15-JINJA-SAFE-FILTER-VULN',
    complexity: 'cross_file',
    expectedFile: 'templates/banner.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: '{{ banner }}',
    files: [
      {
        path: 'web/routes.py',
        content: `from flask import Flask, request, render_template
app = Flask(__name__)

@app.get("/banner")
def show_banner():
    banner = request.args.get("msg", "")
    return render_template("banner.html", banner=banner)
`,
      },
      {
        path: 'templates/banner.html',
        content: `<html><body><div class="alert">{{ banner }}</div></body></html>
`,
      },
    ],
  },
  {
    id: 'PYHO3-21-JINJA-STATIC-HREF-CLEAN',
    title: 'Flask Jinja2 template uses static path prefix for link',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja-static-href-clean',
    description: 'Link uses /docs/{{ slug }} relative path rather than raw untrusted scheme.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO3-16-JINJA-HREF-URL-VULN',
    complexity: 'cross_file',
    expectedFile: 'templates/link.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: 'href="/docs/',
    files: [
      {
        path: 'web/links.py',
        content: `from flask import Flask, request, render_template
app = Flask(__name__)

@app.get("/docs")
def docs():
    slug = request.args.get("slug", "intro")
    return render_template("link.html", slug=slug)
`,
      },
      {
        path: 'templates/link.html',
        content: `<html><body><a href="/docs/{{ slug }}">Read Docs</a></body></html>
`,
      },
    ],
  },
  {
    id: 'PYHO3-22-JINJA-AUTOESCAPE-ON-CLEAN',
    title: 'Jinja2 Environment enables select_autoescape for HTML/XML',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja-autoescape-on-clean',
    description: 'Uses select_autoescape(["html", "xml"]).',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO3-17-JINJA-AUTOESCAPE-OFF-VULN',
    complexity: 'single_file',
    expectedFile: 'render/engine.py',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: 'select_autoescape',
    files: [
      {
        path: 'render/engine.py',
        content: `from jinja2 import Environment, FileSystemLoader, select_autoescape

def build_env():
    return Environment(
        loader=FileSystemLoader("templates"),
        autoescape=select_autoescape(["html", "xml"]),
    )
`,
      },
    ],
  },

  // ============================================================================
  // C. PYTHON XXE & XML PARSER CONFIG (6: 3 vuln, 3 clean)
  // ============================================================================
  {
    id: 'PYHO3-23-LXML-XXE-CROSSFILE-VULN',
    title: 'Flask route passes uploaded XML to helper using lxml resolve_entities=True',
    category: 'XML External Entity (XXE)',
    subcategory: 'lxml-xxe-crossfile',
    description: 'Route forwards request.data to parser helper with resolve_entities=True.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO3-26-LXML-HARDENED-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'parsers/invoice_xml.py',
    expectedRuleIds: ['PY-XXE'],
    expectedVulnFamilies: ['xxe'],
    expectedCwe: 'CWE-611',
    expectedEvidence: 'resolve_entities=True',
    files: [
      {
        path: 'api/upload.py',
        content: `from flask import Flask, request
from parsers.invoice_xml import parse_invoice

app = Flask(__name__)

@app.post("/invoice")
def upload():
    return parse_invoice(request.data)
`,
      },
      {
        path: 'parsers/invoice_xml.py',
        content: `from lxml import etree

def parse_invoice(xml_bytes: bytes):
    parser = etree.XMLParser(resolve_entities=True, load_dtd=True, no_network=False)
    root = etree.fromstring(xml_bytes, parser=parser)
    return {"id": root.attrib.get("id")}
`,
      },
    ],
  },
  {
    id: 'PYHO3-24-SAX-XXE-VULN',
    title: 'FastAPI endpoint enables external general entities on xml.sax parser',
    category: 'XML External Entity (XXE)',
    subcategory: 'sax-xxe',
    description: 'Explicitly sets feature_external_ges=True before parsing request body.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO3-27-DEFUSEDXML-CLEAN',
    complexity: 'single_file',
    expectedFile: 'ingest/sax_feed.py',
    expectedRuleIds: ['PY-XXE'],
    expectedVulnFamilies: ['xxe'],
    expectedCwe: 'CWE-611',
    expectedEvidence: 'feature_external_ges',
    files: [
      {
        path: 'ingest/sax_feed.py',
        content: `import xml.sax
import xml.sax.handler
from fastapi import FastAPI, Request

app = FastAPI()

@app.post("/feed")
async def parse_feed(request: Request):
    body = (await request.body()).decode("utf-8")
    parser = xml.sax.make_parser()
    parser.setFeature(xml.sax.handler.feature_external_ges, True)
    xml.sax.parseString(body, xml.sax.handler.ContentHandler())
    return {"ok": True}
`,
      },
    ],
  },
  {
    id: 'PYHO3-25-PULDOM-XXE-VULN',
    title: 'Django view parses untrusted XML with xml.dom.minidom.parseString',
    category: 'XML External Entity (XXE)',
    subcategory: 'minidom-xml-dos',
    description: 'Passes request.body directly into xml.dom.minidom.parseString.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO3-28-LXML-NO-NETWORK-CLEAN',
    complexity: 'single_file',
    expectedFile: 'feeds/views.py',
    expectedRuleIds: ['PY-XXE'],
    expectedVulnFamilies: ['xxe'],
    expectedCwe: 'CWE-611',
    expectedEvidence: 'minidom.parseString',
    files: [
      {
        path: 'feeds/views.py',
        content: `from xml.dom import minidom
from django.http import JsonResponse

def import_feed(request):
    doc = minidom.parseString(request.body)
    return JsonResponse({"root": doc.documentElement.tagName})
`,
      },
    ],
  },
  {
    id: 'PYHO3-26-LXML-HARDENED-CLEAN',
    title: 'Flask XML helper hardens lxml XMLParser (resolve_entities=False, no_network=True)',
    category: 'XML External Entity (XXE)',
    subcategory: 'lxml-hardened-clean',
    description: 'Explicitly disables entities, DTD loading, and network access.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO3-23-LXML-XXE-CROSSFILE-VULN',
    complexity: 'cross_file',
    expectedFile: 'parsers/invoice_xml.py',
    expectedRuleIds: ['PY-XXE'],
    expectedVulnFamilies: ['xxe'],
    expectedCwe: 'CWE-611',
    expectedEvidence: 'resolve_entities=False',
    files: [
      {
        path: 'api/upload.py',
        content: `from flask import Flask, request
from parsers.invoice_xml import parse_invoice

app = Flask(__name__)

@app.post("/invoice")
def upload():
    return parse_invoice(request.data)
`,
      },
      {
        path: 'parsers/invoice_xml.py',
        content: `from lxml import etree

def parse_invoice(xml_bytes: bytes):
    parser = etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True)
    root = etree.fromstring(xml_bytes, parser=parser)
    return {"id": root.attrib.get("id")}
`,
      },
    ],
  },
  {
    id: 'PYHO3-27-DEFUSEDXML-CLEAN',
    title: 'FastAPI endpoint uses defusedxml.ElementTree safely',
    category: 'XML External Entity (XXE)',
    subcategory: 'defusedxml-clean',
    description: 'Uses defusedxml to block external entities and billion laughs.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO3-24-SAX-XXE-VULN',
    complexity: 'single_file',
    expectedFile: 'ingest/safe_feed.py',
    expectedRuleIds: ['PY-XXE'],
    expectedVulnFamilies: ['xxe'],
    expectedCwe: 'CWE-611',
    expectedEvidence: 'defusedxml',
    files: [
      {
        path: 'ingest/safe_feed.py',
        content: `from defusedxml import ElementTree as SafeET
from fastapi import FastAPI, Request

app = FastAPI()

@app.post("/feed")
async def parse_feed(request: Request):
    body = await request.body()
    root = SafeET.fromstring(body)
    return {"tag": root.tag}
`,
      },
    ],
  },
  {
    id: 'PYHO3-28-LXML-NO-NETWORK-CLEAN',
    title: 'Django XML view uses defusedxml.minidom safely',
    category: 'XML External Entity (XXE)',
    subcategory: 'defusedxml-minidom-clean',
    description: 'Uses defusedxml.minidom.parseString instead of stdlib minidom.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO3-25-PULDOM-XXE-VULN',
    complexity: 'single_file',
    expectedFile: 'feeds/views.py',
    expectedRuleIds: ['PY-XXE'],
    expectedVulnFamilies: ['xxe'],
    expectedCwe: 'CWE-611',
    expectedEvidence: 'defusedxml.minidom',
    files: [
      {
        path: 'feeds/views.py',
        content: `from defusedxml import minidom
from django.http import JsonResponse

def import_feed(request):
    doc = minidom.parseString(request.body)
    return JsonResponse({"root": doc.documentElement.tagName})
`,
      },
    ],
  },

  // ============================================================================
  // D. CROSS-FILE SQLI, CMDI, SSRF, PATH TRAVERSAL, REDIRECT, IDOR (12: 6v, 6c)
  // ============================================================================
  {
    id: 'PYHO3-29-DJANGO-RAW-SQL-FORMAT-VULN',
    title: 'Django view builds raw SQL query via .format() across service module',
    category: 'SQL Injection',
    subcategory: 'django-raw-sql-format',
    description: 'Untrusted filter reaches cursor.execute via str.format() in repo helper.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO3-35-DJANGO-PARAM-SQL-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'ledger/repo.py',
    expectedRuleIds: ['PY-SQLI'],
    expectedVulnFamilies: ['sqli'],
    expectedCwe: 'CWE-89',
    expectedEvidence: 'cursor.execute',
    files: [
      {
        path: 'ledger/views.py',
        content: `from django.http import JsonResponse
from .repo import search_accounts

def find_accounts(request):
    term = request.GET.get("q", "")
    return JsonResponse({"rows": search_accounts(term)})
`,
      },
      {
        path: 'ledger/repo.py',
        content: `from django.db import connection

def search_accounts(term: str):
    sql = "SELECT id, name FROM accounts WHERE name LIKE '%{}%'".format(term)
    with connection.cursor() as cursor:
        cursor.execute(sql)
        return cursor.fetchall()
`,
      },
    ],
  },
  {
    id: 'PYHO3-30-FASTAPI-CMDI-SHELL-VULN',
    title: 'FastAPI endpoint passes untrusted host to subprocess.run(..., shell=True)',
    category: 'Command Injection',
    subcategory: 'fastapi-cmdi-shell',
    description: 'Query parameter flows across helper into subprocess.run with shell=True.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO3-36-FASTAPI-CMDI-ARGV-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'ops/net_tools.py',
    expectedRuleIds: ['PY-CMDI'],
    expectedVulnFamilies: ['cmdi'],
    expectedCwe: 'CWE-78',
    expectedEvidence: 'shell=True',
    files: [
      {
        path: 'ops/routes.py',
        content: `from fastapi import FastAPI
from ops.net_tools import lookup_host

app = FastAPI()

@app.get("/dns")
def dns(host: str):
    return {"output": lookup_host(host)}
`,
      },
      {
        path: 'ops/net_tools.py',
        content: `import subprocess

def lookup_host(host: str) -> str:
    res = subprocess.run(f"nslookup {host}", shell=True, capture_output=True, text=True)
    return res.stdout
`,
      },
    ],
  },
  {
    id: 'PYHO3-31-FLASK-SSRF-REQUESTS-VULN',
    title: 'Flask route fetches user-supplied webhook URL without allowlist',
    category: 'Server-Side Request Forgery (SSRF)',
    subcategory: 'flask-ssrf',
    description: 'Untrusted callback URL flows across service into requests.get().',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO3-37-FLASK-SSRF-ALLOWLIST-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'webhooks/fetcher.py',
    expectedRuleIds: ['PY-SSRF'],
    expectedVulnFamilies: ['ssrf'],
    expectedCwe: 'CWE-918',
    expectedEvidence: 'requests.get',
    files: [
      {
        path: 'webhooks/routes.py',
        content: `from flask import Flask, request
from webhooks.fetcher import fetch_preview

app = Flask(__name__)

@app.get("/preview")
def preview():
    target = request.args.get("url", "")
    return {"len": len(fetch_preview(target))}
`,
      },
      {
        path: 'webhooks/fetcher.py',
        content: `import requests

def fetch_preview(url: str) -> str:
    return requests.get(url, timeout=3).text
`,
      },
    ],
  },
  {
    id: 'PYHO3-32-FLASK-PATH-TRAVERSAL-VULN',
    title: 'Flask download endpoint opens user-supplied filename without boundary check',
    category: 'Path Traversal',
    subcategory: 'flask-path-traversal',
    description: 'Untrusted file name joined with os.path.join and opened directly.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO3-38-FLASK-PATH-CONFINED-CLEAN',
    complexity: 'single_file',
    expectedFile: 'files/routes.py',
    expectedRuleIds: ['PY-PATH-TRAVERSAL'],
    expectedVulnFamilies: ['path-traversal'],
    expectedCwe: 'CWE-22',
    expectedEvidence: 'open(',
    files: [
      {
        path: 'files/routes.py',
        content: `import os
from flask import Flask, request

app = Flask(__name__)
BASE_DIR = "/srv/exports"

@app.get("/export")
def download_export():
    name = request.args.get("file", "")
    path = os.path.join(BASE_DIR, name)
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()
`,
      },
    ],
  },
  {
    id: 'PYHO3-33-FLASK-OPEN-REDIRECT-VULN',
    title: 'Flask logout redirects directly to unvalidated next query parameter',
    category: 'Open Redirect',
    subcategory: 'flask-open-redirect',
    description: 'Directly redirects to request.args.get("next") without URL validation.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO3-39-FLASK-REDIRECT-SAFE-CLEAN',
    complexity: 'single_file',
    expectedFile: 'auth/logout.py',
    expectedRuleIds: ['PY-OPEN-REDIRECT'],
    expectedVulnFamilies: ['open-redirect'],
    expectedCwe: 'CWE-601',
    expectedEvidence: 'redirect(next_url)',
    files: [
      {
        path: 'auth/logout.py',
        content: `from flask import Flask, request, redirect

app = Flask(__name__)

@app.get("/logout")
def logout():
    next_url = request.args.get("next", "/")
    return redirect(next_url)
`,
      },
    ],
  },
  {
    id: 'PYHO3-34-FASTAPI-IDOR-VULN',
    title: 'FastAPI document endpoint fetches user record by path ID without ownership check',
    category: 'Broken Access Control & IDOR',
    subcategory: 'fastapi-idor',
    description: 'Authenticated route fetches Invoice by ID without checking invoice.owner_id == current_user.id.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO3-40-FASTAPI-IDOR-OWNER-CLEAN',
    complexity: 'single_file',
    expectedFile: 'billing/routes.py',
    expectedRuleIds: ['PY-IDOR'],
    expectedVulnFamilies: ['idor', 'auth'],
    expectedCwe: 'CWE-639',
    expectedEvidence: 'Invoice',
    files: [
      {
        path: 'billing/routes.py',
        content: `from fastapi import FastAPI, Depends

app = FastAPI()

def get_current_user():
    return {"id": 1}

@app.get("/invoices/{invoice_id}")
def get_invoice(invoice_id: int, current_user=Depends(get_current_user)):
    invoice = db.query(Invoice).filter_by(id=invoice_id).first()
    return {"invoice": invoice}
`,
      },
    ],
  },
  {
    id: 'PYHO3-35-DJANGO-PARAM-SQL-CLEAN',
    title: 'Django repo uses parameterized cursor.execute query',
    category: 'SQL Injection',
    subcategory: 'django-param-sql-clean',
    description: 'Passes user term via %s parameter tuple.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO3-29-DJANGO-RAW-SQL-FORMAT-VULN',
    complexity: 'cross_file',
    expectedFile: 'ledger/repo.py',
    expectedRuleIds: ['PY-SQLI'],
    expectedVulnFamilies: ['sqli'],
    expectedCwe: 'CWE-89',
    expectedEvidence: 'cursor.execute',
    files: [
      {
        path: 'ledger/views.py',
        content: `from django.http import JsonResponse
from .repo import search_accounts

def find_accounts(request):
    term = request.GET.get("q", "")
    return JsonResponse({"rows": search_accounts(term)})
`,
      },
      {
        path: 'ledger/repo.py',
        content: `from django.db import connection

def search_accounts(term: str):
    with connection.cursor() as cursor:
        cursor.execute("SELECT id, name FROM accounts WHERE name LIKE %s", [f"%{term}%"])
        return cursor.fetchall()
`,
      },
    ],
  },
  {
    id: 'PYHO3-36-FASTAPI-CMDI-ARGV-CLEAN',
    title: 'FastAPI endpoint runs subprocess with shell=False and strict hostname regex validation',
    category: 'Command Injection',
    subcategory: 'fastapi-cmdi-argv-clean',
    description: 'Validates hostname and invokes subprocess.run with argument list and shell=False.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO3-30-FASTAPI-CMDI-SHELL-VULN',
    complexity: 'cross_file',
    expectedFile: 'ops/net_tools.py',
    expectedRuleIds: ['PY-CMDI'],
    expectedVulnFamilies: ['cmdi'],
    expectedCwe: 'CWE-78',
    expectedEvidence: 'shell=False',
    files: [
      {
        path: 'ops/routes.py',
        content: `import re
from fastapi import FastAPI, HTTPException
from ops.net_tools import lookup_host

app = FastAPI()

@app.get("/dns")
def dns(host: str):
    if not re.fullmatch(r"[a-zA-Z0-9.-]{1,120}", host):
        raise HTTPException(status_code=400, detail="invalid host")
    return {"output": lookup_host(host)}
`,
      },
      {
        path: 'ops/net_tools.py',
        content: `import subprocess

def lookup_host(host: str) -> str:
    res = subprocess.run(["nslookup", host], shell=False, capture_output=True, text=True)
    return res.stdout
`,
      },
    ],
  },
  {
    id: 'PYHO3-37-FLASK-SSRF-ALLOWLIST-CLEAN',
    title: 'Flask webhook route maps user key to static allowlisted endpoint',
    category: 'Server-Side Request Forgery (SSRF)',
    subcategory: 'flask-ssrf-allowlist-clean',
    description: 'Looks up static URL from ALLOWED_TARGETS dict instead of user URL.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO3-31-FLASK-SSRF-REQUESTS-VULN',
    complexity: 'cross_file',
    expectedFile: 'webhooks/fetcher.py',
    expectedRuleIds: ['PY-SSRF'],
    expectedVulnFamilies: ['ssrf'],
    expectedCwe: 'CWE-918',
    expectedEvidence: 'ALLOWED_TARGETS',
    files: [
      {
        path: 'webhooks/routes.py',
        content: `from flask import Flask, request, abort
from webhooks.fetcher import fetch_preview

app = Flask(__name__)
ALLOWED_TARGETS = {"status": "https://status.example.com/health"}

@app.get("/preview")
def preview():
    key = request.args.get("target", "")
    url = ALLOWED_TARGETS.get(key)
    if not url:
        abort(400)
    return {"len": len(fetch_preview(url))}
`,
      },
      {
        path: 'webhooks/fetcher.py',
        content: `import requests

def fetch_preview(url: str) -> str:
    return requests.get(url, timeout=3).text
`,
      },
    ],
  },
  {
    id: 'PYHO3-38-FLASK-PATH-CONFINED-CLEAN',
    title: 'Flask export endpoint confines resolved path inside BASE_DIR',
    category: 'Path Traversal',
    subcategory: 'flask-path-confined-clean',
    description: 'Uses os.path.realpath + startswith check before opening file.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO3-32-FLASK-PATH-TRAVERSAL-VULN',
    complexity: 'single_file',
    expectedFile: 'files/routes.py',
    expectedRuleIds: ['PY-PATH-TRAVERSAL'],
    expectedVulnFamilies: ['path-traversal'],
    expectedCwe: 'CWE-22',
    expectedEvidence: 'realpath',
    files: [
      {
        path: 'files/routes.py',
        content: `import os
from flask import Flask, request, abort

app = Flask(__name__)
BASE_DIR = os.path.realpath("/srv/exports")

@app.get("/export")
def download_export():
    name = request.args.get("file", "")
    candidate = os.path.realpath(os.path.join(BASE_DIR, name))
    if not candidate.startswith(BASE_DIR + os.sep):
        abort(403)
    with open(candidate, "r", encoding="utf-8") as fh:
        return fh.read()
`,
      },
    ],
  },
  {
    id: 'PYHO3-39-FLASK-REDIRECT-SAFE-CLEAN',
    title: 'Flask logout validates netloc, scheme, and backslash before redirecting',
    category: 'Open Redirect',
    subcategory: 'flask-redirect-safe-clean',
    description: 'Rejects any netloc, scheme, or backslash in next_url.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO3-33-FLASK-OPEN-REDIRECT-VULN',
    complexity: 'single_file',
    expectedFile: 'auth/logout.py',
    expectedRuleIds: ['PY-OPEN-REDIRECT'],
    expectedVulnFamilies: ['open-redirect'],
    expectedCwe: 'CWE-601',
    expectedEvidence: 'urlsplit',
    files: [
      {
        path: 'auth/logout.py',
        content: `from urllib.parse import urlsplit
from flask import Flask, request, redirect

app = Flask(__name__)

@app.get("/logout")
def logout():
    next_url = request.args.get("next", "/")
    parsed = urlsplit(next_url)
    if not next_url or parsed.netloc != "" or parsed.scheme != "" or "\\\\" in next_url:
        next_url = "/"
    return redirect(next_url)
`,
      },
    ],
  },
  {
    id: 'PYHO3-40-FASTAPI-IDOR-OWNER-CLEAN',
    title: 'FastAPI invoice endpoint enforces owner_id == current_user.id',
    category: 'Broken Access Control & IDOR',
    subcategory: 'fastapi-idor-owner-clean',
    description: 'Queries Invoice scoped by both id and owner_id.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO3-34-FASTAPI-IDOR-VULN',
    complexity: 'single_file',
    expectedFile: 'billing/routes.py',
    expectedRuleIds: ['PY-IDOR'],
    expectedVulnFamilies: ['idor', 'auth'],
    expectedCwe: 'CWE-639',
    expectedEvidence: 'owner_id=current_user',
    files: [
      {
        path: 'billing/routes.py',
        content: `from fastapi import FastAPI, Depends, HTTPException

app = FastAPI()

def get_current_user():
    return {"id": 1}

@app.get("/invoices/{invoice_id}")
def get_invoice(invoice_id: int, current_user=Depends(get_current_user)):
    invoice = db.query(Invoice).filter_by(id=invoice_id, owner_id=current_user["id"]).first()
    if not invoice:
        raise HTTPException(status_code=404, detail="Not found")
    return {"invoice": invoice}
`,
      },
    ],
  },
];
