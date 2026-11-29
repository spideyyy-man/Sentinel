/**
 * Phase 10 — Development & Regression Python Synthetic Corpus (`python-synthetic-v2`).
 *
 * Covers the four Phase 10 depth areas with multi-file realistic applications
 * (both positive vulnerable cases and negative clean controls):
 *   1. Generalized Django & Python SQL construction (8 cases)
 *   2. Jinja2 / Flask template security & context-sensitive XSS (12 cases)
 *   3. Django Templates security & context-sensitive XSS (8 cases)
 *   4. Python XXE & unsafe XML parsing across lxml, sax, ElementTree, minidom, expat, defusedxml (10 cases)
 *
 * Total: 38 multi-file realistic Python applications (23 vulnerable + 15 clean controls).
 */

import type { SyntheticFixtureCase } from '../../types';

export const PYTHON_SYNTHETIC_V2_CORPUS: SyntheticFixtureCase[] = [
  // ============================================================================
  // 1. DJANGO & PYTHON SQL CONSTRUCTION (8 cases: 5 vuln, 3 clean)
  // ============================================================================
  {
    id: 'PYS2-01-SQLI-DJANGO-FORMAT-LITERAL-VULN',
    title: 'Django cursor.execute with inline string literal .format() across files',
    category: 'SQL Injection',
    subcategory: 'django-cursor-inline-format',
    description: 'Django view passes query parameter to repository calling "SELECT ... {}".format(val) inside cursor.execute.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYS2-06-SQLI-DJANGO-PARAM-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'orders/repo.py',
    expectedRuleIds: ['PY-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedCwe: 'CWE-89',
    expectedEvidence: 'cursor.execute("SELECT id, total FROM orders WHERE region = \'{}\'".format(region))',
    files: [
      {
        path: 'orders/urls.py',
        content: `from django.urls import path
from . import views

urlpatterns = [
    path("orders/by-region/", views.orders_by_region),
]
`,
      },
      {
        path: 'orders/views.py',
        content: `from django.http import JsonResponse
from .repo import fetch_region_orders

def orders_by_region(request):
    region = request.GET.get("region", "")
    rows = fetch_region_orders(region)
    return JsonResponse({"orders": rows})
`,
      },
      {
        path: 'orders/repo.py',
        content: `from django.db import connection

def fetch_region_orders(region: str):
    with connection.cursor() as cursor:
        cursor.execute("SELECT id, total FROM orders WHERE region = '{}'".format(region))
        return cursor.fetchall()
`,
      },
    ],
  },
  {
    id: 'PYS2-02-SQLI-DJANGO-CONST-SQL-FORMAT-MAP-VULN',
    title: 'Django cursor.execute using imported SQL constant with .format_map()',
    category: 'SQL Injection',
    subcategory: 'django-const-sql-format-map',
    description: 'SQL query template constant imported from sql_templates.py and formatted via .format_map() with tainted input.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYS2-07-SQLI-DJANGO-ORM-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'billing/service.py',
    expectedRuleIds: ['PY-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedCwe: 'CWE-89',
    expectedEvidence: 'cursor.execute(INVOICE_SQL.format_map({"status": status}))',
    files: [
      {
        path: 'billing/sql_templates.py',
        content: `INVOICE_SQL = "SELECT id, amount FROM billing_invoice WHERE status = '{status}'"\n`,
      },
      {
        path: 'billing/views.py',
        content: `from django.http import JsonResponse
from .service import list_invoices

def invoices_view(request):
    status = request.GET.get("status", "open")
    return JsonResponse({"items": list_invoices(status)})
`,
      },
      {
        path: 'billing/service.py',
        content: `from django.db import connection
from .sql_templates import INVOICE_SQL

def list_invoices(status: str):
    query = INVOICE_SQL.format_map({"status": status})
    with connection.cursor() as cursor:
        cursor.execute(query)
        return cursor.fetchall()
`,
      },
    ],
  },
  {
    id: 'PYS2-03-SQLI-DJANGO-AUGASSIGN-BRANCH-VULN',
    title: 'Django branch-dependent SQL += construction into cursor.execute',
    category: 'SQL Injection',
    subcategory: 'django-augassign-branch',
    description: 'Conditional branch appends untrusted sort/filter clause via += before cursor.execute.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYS2-06-SQLI-DJANGO-PARAM-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'catalog/search.py',
    expectedRuleIds: ['PY-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedCwe: 'CWE-89',
    expectedEvidence: 'sql += f" AND category = \'{cat}\'"',
    files: [
      {
        path: 'catalog/views.py',
        content: `from django.http import JsonResponse
from .search import search_catalog

def search_view(request):
    cat = request.GET.get("category")
    return JsonResponse({"results": search_catalog(cat)})
`,
      },
      {
        path: 'catalog/search.py',
        content: `from django.db import connection

def search_catalog(cat):
    sql = "SELECT id, name FROM catalog_product WHERE active = 1"
    if cat:
        sql += f" AND category = '{cat}'"
    with connection.cursor() as cursor:
        cursor.execute(sql)
        return cursor.fetchall()
`,
      },
    ],
  },
  {
    id: 'PYS2-04-SQLI-DJANGO-EXTRA-WHERE-VULN',
    title: 'Django ORM QuerySet.extra(where=[...]) SQL injection',
    category: 'SQL Injection',
    subcategory: 'django-extra-where',
    description: 'Untrusted filter input interpolated into Django QuerySet.extra(where=[...]).',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYS2-07-SQLI-DJANGO-ORM-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'crm/views.py',
    expectedRuleIds: ['PY-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedCwe: 'CWE-89',
    expectedEvidence: 'Customer.objects.extra(where=[f"email = \'{email}\'"])',
    files: [
      {
        path: 'crm/urls.py',
        content: `from django.urls import path
from . import views

urlpatterns = [path("customers/", views.find_customer)]
`,
      },
      {
        path: 'crm/views.py',
        content: `from django.http import JsonResponse
from .models import Customer

def find_customer(request):
    email = request.GET.get("email", "")
    qs = Customer.objects.extra(where=[f"email = '{email}'"])
    return JsonResponse({"count": qs.count()})
`,
      },
    ],
  },
  {
    id: 'PYS2-05-SQLI-DJANGO-RAWSQL-MODULO-VULN',
    title: 'Django RawSQL with % string interpolation',
    category: 'SQL Injection',
    subcategory: 'django-rawsql-percent',
    description: 'User input interpolated via % into Django expressions.RawSQL.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYS2-08-SQLI-DJANGO-RAWSQL-PARAM-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'metrics/views.py',
    expectedRuleIds: ['PY-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedCwe: 'CWE-89',
    expectedEvidence: 'RawSQL("SELECT score FROM metrics WHERE tag = \'%s\'" % tag, [])',
    files: [
      {
        path: 'metrics/urls.py',
        content: `from django.urls import path
from . import views
urlpatterns = [path("metrics/", views.tag_metrics)]
`,
      },
      {
        path: 'metrics/views.py',
        content: `from django.db.models.expressions import RawSQL
from django.http import JsonResponse
from .models import Metric

def tag_metrics(request):
    tag = request.GET.get("tag", "")
    qs = Metric.objects.annotate(val=RawSQL("SELECT score FROM metrics WHERE tag = '%s'" % tag, []))
    return JsonResponse({"count": qs.count()})
`,
      },
    ],
  },
  {
    id: 'PYS2-06-SQLI-DJANGO-PARAM-CLEAN',
    title: 'Safe Django cursor.execute with parameterized %s placeholders',
    category: 'SQL Injection',
    subcategory: 'django-cursor-param-safe',
    description: 'Django repository passes user input as second bind parameter tuple to cursor.execute.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYS2-01-SQLI-DJANGO-FORMAT-LITERAL-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'orders/repo.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'cursor.execute("SELECT id, total FROM orders WHERE region = %s", [region])',
    files: [
      {
        path: 'orders/views.py',
        content: `from django.http import JsonResponse
from .repo import fetch_region_orders

def orders_by_region(request):
    region = request.GET.get("region", "")
    return JsonResponse({"orders": fetch_region_orders(region)})
`,
      },
      {
        path: 'orders/repo.py',
        content: `from django.db import connection

def fetch_region_orders(region: str):
    with connection.cursor() as cursor:
        cursor.execute("SELECT id, total FROM orders WHERE region = %s", [region])
        return cursor.fetchall()
`,
      },
    ],
  },
  {
    id: 'PYS2-07-SQLI-DJANGO-ORM-CLEAN',
    title: 'Safe Django ORM filter() lookup',
    category: 'SQL Injection',
    subcategory: 'django-orm-safe',
    description: 'Django view queries database safely using Customer.objects.filter(email=email).',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYS2-04-SQLI-DJANGO-EXTRA-WHERE-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'crm/views.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'Customer.objects.filter(email=email)',
    files: [
      {
        path: 'crm/views.py',
        content: `from django.http import JsonResponse
from .models import Customer

def find_customer(request):
    email = request.GET.get("email", "")
    qs = Customer.objects.filter(email=email)
    return JsonResponse({"count": qs.count()})
`,
      },
    ],
  },
  {
    id: 'PYS2-08-SQLI-DJANGO-RAWSQL-PARAM-CLEAN',
    title: 'Safe Django RawSQL using bound parameter list',
    category: 'SQL Injection',
    subcategory: 'django-rawsql-param-safe',
    description: 'RawSQL receives a constant SQL string with %s placeholder and user input in the params list.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYS2-05-SQLI-DJANGO-RAWSQL-MODULO-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'metrics/views.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'RawSQL("SELECT score FROM metrics WHERE tag = %s", [tag])',
    files: [
      {
        path: 'metrics/views.py',
        content: `from django.db.models.expressions import RawSQL
from django.http import JsonResponse
from .models import Metric

def tag_metrics(request):
    tag = request.GET.get("tag", "")
    qs = Metric.objects.annotate(val=RawSQL("SELECT score FROM metrics WHERE tag = %s", [tag]))
    return JsonResponse({"count": qs.count()})
`,
      },
    ],
  },

  // ============================================================================
  // 2. JINJA2 / FLASK TEMPLATE SECURITY (12 cases: 7 vuln, 5 clean)
  // ============================================================================
  {
    id: 'PYS2-09-JINJA-SAFE-FILTER-XFILE-VULN',
    title: 'Flask Jinja2 XSS via |safe filter on cross-file view context',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja2-safe-filter-xfile',
    description: 'Flask route passes untrusted bio through helper into Jinja2 template rendered with {{ bio|safe }}.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYS2-16-JINJA-AUTOESCAPE-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'templates/profile.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: '{{ bio|safe }}',
    files: [
      {
        path: 'app.py',
        content: `from flask import Flask, request, render_template
from helpers import build_profile_context

app = Flask(__name__)

@app.get("/profile")
def profile():
    bio = request.args.get("bio", "")
    ctx = build_profile_context(bio)
    return render_template("profile.html", **ctx)
`,
      },
      {
        path: 'helpers.py',
        content: `def build_profile_context(bio: str):
    return {"bio": bio.strip()}
`,
      },
      {
        path: 'templates/profile.html',
        content: `<!doctype html>
<html>
<body>
  <h1>User Profile</h1>
  <div class="bio">{{ bio|safe }}</div>
</body>
</html>
`,
      },
    ],
  },
  {
    id: 'PYS2-10-JINJA-ENV-AUTOESCAPE-FALSE-VULN',
    title: 'Jinja2 Environment(autoescape=False) rendering untrusted input into HTML',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja2-env-autoescape-false',
    description: 'Standalone Jinja2 Environment explicitly disables autoescaping while rendering untrusted comment.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYS2-17-JINJA-ENV-SELECT-AUTOESCAPE-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'templates/comment.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS', 'PY-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: 'Environment(loader=FileSystemLoader("templates"), autoescape=False)',
    files: [
      {
        path: 'app.py',
        content: `from flask import Flask, request
from jinja2 import Environment, FileSystemLoader

app = Flask(__name__)
env = Environment(loader=FileSystemLoader("templates"), autoescape=False)

@app.get("/comment")
def show_comment():
    text = request.args.get("text", "")
    tmpl = env.get_template("comment.html")
    return tmpl.render(comment=text)
`,
      },
      {
        path: 'templates/comment.html',
        content: `<div class="comment">{{ comment }}</div>\n`,
      },
    ],
  },
  {
    id: 'PYS2-11-JINJA-URL-HREF-XSS-VULN',
    title: 'Flask Jinja2 javascript: URL injection in href attribute',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja2-url-href',
    description: 'Untrusted website URL rendered directly in <a href="{{ website }}"> without scheme allowlist.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYS2-18-JINJA-URL-ALLOWLIST-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'templates/link.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: '<a href="{{ website }}">Visit</a>',
    files: [
      {
        path: 'app.py',
        content: `from flask import Flask, request, render_template

app = Flask(__name__)

@app.get("/card")
def card():
    website = request.args.get("website", "")
    return render_template("link.html", website=website)
`,
      },
      {
        path: 'templates/link.html',
        content: `<html><body><a href="{{ website }}">Visit</a></body></html>\n`,
      },
    ],
  },
  {
    id: 'PYS2-12-JINJA-SCRIPT-JS-CONTEXT-VULN',
    title: 'Flask Jinja2 XSS via untrusted variable inside <script> block',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja2-js-context',
    description: 'Untrusted query term interpolated inside inline JavaScript without |tojson.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYS2-19-JINJA-TOJSON-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'templates/search.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: '<script>const q = "{{ query }}";</script>',
    files: [
      {
        path: 'app.py',
        content: `from flask import Flask, request, render_template

app = Flask(__name__)

@app.get("/search")
def search():
    query = request.args.get("q", "")
    return render_template("search.html", query=query)
`,
      },
      {
        path: 'templates/search.html',
        content: `<html><body>
<script>const q = "{{ query }}";</script>
</body></html>
`,
      },
    ],
  },
  {
    id: 'PYS2-13-JINJA-EXTENDS-INCLUDE-SAFE-VULN',
    title: 'Flask Jinja2 XSS through extends + include partial using |safe',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja2-extends-include-safe',
    description: 'Child template extends base.html and includes partials/banner.html which outputs {{ notice|safe }}.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYS2-16-JINJA-AUTOESCAPE-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'templates/partials/banner.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: '{{ notice|safe }}',
    files: [
      {
        path: 'app.py',
        content: `from flask import Flask, request, render_template

app = Flask(__name__)

@app.get("/home")
def home():
    notice = request.args.get("notice", "")
    return render_template("home.html", notice=notice)
`,
      },
      {
        path: 'templates/base.html',
        content: `<!doctype html><html><body>{% block content %}{% endblock %}</body></html>\n`,
      },
      {
        path: 'templates/home.html',
        content: `{% extends "base.html" %}
{% block content %}
  {% include "partials/banner.html" %}
{% endblock %}
`,
      },
      {
        path: 'templates/partials/banner.html',
        content: `<div class="banner">{{ notice|safe }}</div>\n`,
      },
    ],
  },
  {
    id: 'PYS2-14-JINJA-UNQUOTED-ATTR-VULN',
    title: 'Flask Jinja2 XSS in unquoted HTML attribute',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja2-unquoted-attr',
    description: 'Untrusted value placed in an unquoted HTML attribute allowing event handler injection.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYS2-16-JINJA-AUTOESCAPE-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'templates/badge.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: '<div data-label={{ label }}></div>',
    files: [
      {
        path: 'app.py',
        content: `from flask import Flask, request, render_template
app = Flask(__name__)

@app.get("/badge")
def badge():
    label = request.args.get("label", "")
    return render_template("badge.html", label=label)
`,
      },
      {
        path: 'templates/badge.html',
        content: `<html><body><div data-label={{ label }}>Badge</div></body></html>\n`,
      },
    ],
  },
  {
    id: 'PYS2-15-JINJA-MARKUP-CROSSFILE-VULN',
    title: 'Flask Jinja2 XSS via Markup() wrapped in helper and rendered in template',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja2-markup-crossfile',
    description: 'Helper wraps untrusted input with markupsafe.Markup(), bypassing Jinja2 autoescaping in template.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYS2-20-JINJA-BLEACH-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'templates/note.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS', 'PY-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: 'Markup(f"<p>{note}</p>")',
    files: [
      {
        path: 'app.py',
        content: `from flask import Flask, request, render_template
from formatter import format_note

app = Flask(__name__)

@app.get("/note")
def show_note():
    raw = request.args.get("note", "")
    rendered = format_note(raw)
    return render_template("note.html", body=rendered)
`,
      },
      {
        path: 'formatter.py',
        content: `from markupsafe import Markup

def format_note(note: str):
    return Markup(f"<p>{note}</p>")
`,
      },
      {
        path: 'templates/note.html',
        content: `<article>{{ body }}</article>\n`,
      },
    ],
  },
  {
    id: 'PYS2-16-JINJA-AUTOESCAPE-CLEAN',
    title: 'Safe Flask Jinja2 autoescaped HTML text & quoted attribute',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja2-autoescape-safe',
    description: 'Flask autoescapes .html templates by default; {{ bio }} and quoted data-name="{{ bio }}" are safe.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYS2-09-JINJA-SAFE-FILTER-XFILE-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'templates/profile.html',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: '<div data-name="{{ bio }}">{{ bio }}</div>',
    files: [
      {
        path: 'app.py',
        content: `from flask import Flask, request, render_template
app = Flask(__name__)

@app.get("/profile")
def profile():
    bio = request.args.get("bio", "")
    return render_template("profile.html", bio=bio)
`,
      },
      {
        path: 'templates/profile.html',
        content: `<!doctype html><html><body><div data-name="{{ bio }}">{{ bio }}</div></body></html>\n`,
      },
    ],
  },
  {
    id: 'PYS2-17-JINJA-ENV-SELECT-AUTOESCAPE-CLEAN',
    title: 'Safe Jinja2 Environment with select_autoescape(["html"])',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja2-select-autoescape-safe',
    description: 'Jinja2 Environment enables select_autoescape for HTML templates.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYS2-10-JINJA-ENV-AUTOESCAPE-FALSE-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'templates/comment.html',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'select_autoescape(["html", "xml"])',
    files: [
      {
        path: 'app.py',
        content: `from flask import Flask, request
from jinja2 import Environment, FileSystemLoader, select_autoescape

app = Flask(__name__)
env = Environment(loader=FileSystemLoader("templates"), autoescape=select_autoescape(["html", "xml"]))

@app.get("/comment")
def show_comment():
    text = request.args.get("text", "")
    return env.get_template("comment.html").render(comment=text)
`,
      },
      {
        path: 'templates/comment.html',
        content: `<div class="comment">{{ comment }}</div>\n`,
      },
    ],
  },
  {
    id: 'PYS2-18-JINJA-URL-ALLOWLIST-CLEAN',
    title: 'Safe Flask Jinja2 href attribute after https:// prefix allowlist',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja2-url-allowlist-safe',
    description: 'Route validates website.startswith(("https://", "http://")) before rendering href.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYS2-11-JINJA-URL-HREF-XSS-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'templates/link.html',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'if not website.startswith(("https://", "http://")): return "", 400',
    files: [
      {
        path: 'app.py',
        content: `from flask import Flask, request, render_template

app = Flask(__name__)

@app.get("/card")
def card():
    website = request.args.get("website", "")
    if not website.startswith(("https://", "http://")):
        return "Invalid URL", 400
    return render_template("link.html", website=website)
`,
      },
      {
        path: 'templates/link.html',
        content: `<html><body><a href="{{ website }}">Visit</a></body></html>\n`,
      },
    ],
  },
  {
    id: 'PYS2-19-JINJA-TOJSON-CLEAN',
    title: 'Safe Flask Jinja2 JavaScript serialization via |tojson',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja2-tojson-safe',
    description: 'Untrusted value safely serialized inside <script> using Jinja2 |tojson filter.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYS2-12-JINJA-SCRIPT-JS-CONTEXT-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'templates/search.html',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'const q = {{ query|tojson }};',
    files: [
      {
        path: 'app.py',
        content: `from flask import Flask, request, render_template
app = Flask(__name__)

@app.get("/search")
def search():
    query = request.args.get("q", "")
    return render_template("search.html", query=query)
`,
      },
      {
        path: 'templates/search.html',
        content: `<html><body><script>const q = {{ query|tojson }};</script></body></html>\n`,
      },
    ],
  },
  {
    id: 'PYS2-20-JINJA-BLEACH-CLEAN',
    title: 'Safe Flask Jinja2 |safe after bleach.clean() sanitization',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja2-bleach-clean-safe',
    description: 'Untrusted HTML sanitized with bleach.clean() before rendering with |safe.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYS2-15-JINJA-MARKUP-CROSSFILE-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'templates/note.html',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'bleach.clean(raw)',
    files: [
      {
        path: 'app.py',
        content: `import bleach
from flask import Flask, request, render_template

app = Flask(__name__)

@app.get("/note")
def show_note():
    raw = request.args.get("note", "")
    safe_html = bleach.clean(raw)
    return render_template("note.html", body=safe_html)
`,
      },
      {
        path: 'templates/note.html',
        content: `<article>{{ body|safe }}</article>\n`,
      },
    ],
  },

  // ============================================================================
  // 3. DJANGO TEMPLATES SECURITY (8 cases: 5 vuln, 3 clean)
  // ============================================================================
  {
    id: 'PYS2-21-DJANGO-TMPL-SAFE-FILTER-VULN',
    title: 'Django template XSS via {{ announcement|safe }}',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'django-template-safe-filter',
    description: 'Django view renders untrusted GET parameter into template using |safe filter.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYS2-26-DJANGO-TMPL-AUTOESCAPE-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'portal/templates/portal/banner.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: '{{ announcement|safe }}',
    files: [
      {
        path: 'portal/urls.py',
        content: `from django.urls import path
from . import views
urlpatterns = [path("banner/", views.banner_view)]
`,
      },
      {
        path: 'portal/views.py',
        content: `from django.shortcuts import render

def banner_view(request):
    announcement = request.GET.get("msg", "")
    return render(request, "portal/banner.html", {"announcement": announcement})
`,
      },
      {
        path: 'portal/templates/portal/banner.html',
        content: `<section class="alert">{{ announcement|safe }}</section>\n`,
      },
    ],
  },
  {
    id: 'PYS2-22-DJANGO-TMPL-AUTOESCAPE-OFF-VULN',
    title: 'Django template XSS inside {% autoescape off %} block',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'django-autoescape-off',
    description: 'Django template wraps untrusted user comment inside {% autoescape off %}...{% endautoescape %}.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYS2-26-DJANGO-TMPL-AUTOESCAPE-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'forum/templates/forum/post.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: '{% autoescape off %}{{ body }}{% endautoescape %}',
    files: [
      {
        path: 'forum/views.py',
        content: `from django.shortcuts import render

def post_detail(request):
    body = request.POST.get("body", "")
    return render(request, "forum/post.html", {"body": body})
`,
      },
      {
        path: 'forum/templates/forum/post.html',
        content: `<div>{% autoescape off %}{{ body }}{% endautoescape %}</div>\n`,
      },
    ],
  },
  {
    id: 'PYS2-23-DJANGO-TMPL-MARK-SAFE-VULN',
    title: 'Django mark_safe() helper passed to template context',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'django-mark-safe-template',
    description: 'Django view calls mark_safe() on untrusted input and renders it in template.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYS2-28-DJANGO-FORMAT-HTML-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'docs/templates/docs/preview.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS', 'PY-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: 'mark_safe(snippet)',
    files: [
      {
        path: 'docs/views.py',
        content: `from django.shortcuts import render
from django.utils.safestring import mark_safe

def preview_doc(request):
    snippet = request.GET.get("snippet", "")
    return render(request, "docs/preview.html", {"html_preview": mark_safe(snippet)})
`,
      },
      {
        path: 'docs/templates/docs/preview.html',
        content: `<div class="preview">{{ html_preview }}</div>\n`,
      },
    ],
  },
  {
    id: 'PYS2-24-DJANGO-TMPL-URL-HREF-VULN',
    title: 'Django template XSS in href attribute with untrusted redirect link',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'django-href-xss',
    description: 'Django view renders untrusted next_url directly into <a href="{{ next_url }}">.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYS2-26-DJANGO-TMPL-AUTOESCAPE-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'accounts/templates/accounts/done.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: '<a href="{{ next_url }}">Continue</a>',
    files: [
      {
        path: 'accounts/views.py',
        content: `from django.shortcuts import render

def done_view(request):
    next_url = request.GET.get("next", "/")
    return render(request, "accounts/done.html", {"next_url": next_url})
`,
      },
      {
        path: 'accounts/templates/accounts/done.html',
        content: `<p><a href="{{ next_url }}">Continue</a></p>\n`,
      },
    ],
  },
  {
    id: 'PYS2-25-DJANGO-TMPL-SCRIPT-JS-VULN',
    title: 'Django template XSS inside inline <script> without json_script',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'django-script-context',
    description: 'Untrusted username embedded inside <script> tag in Django template without |json_script.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYS2-27-DJANGO-JSON-SCRIPT-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'dash/templates/dash/index.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: '<script>var user = "{{ username }}";</script>',
    files: [
      {
        path: 'dash/views.py',
        content: `from django.shortcuts import render

def dashboard(request):
    username = request.GET.get("user", "")
    return render(request, "dash/index.html", {"username": username})
`,
      },
      {
        path: 'dash/templates/dash/index.html',
        content: `<script>var user = "{{ username }}";</script>\n`,
      },
    ],
  },
  {
    id: 'PYS2-26-DJANGO-TMPL-AUTOESCAPE-CLEAN',
    title: 'Safe Django autoescaped template output',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'django-autoescape-safe',
    description: 'Django template renders untrusted value inside HTML text with default autoescaping active.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYS2-21-DJANGO-TMPL-SAFE-FILTER-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'portal/templates/portal/banner.html',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: '<section class="alert">{{ announcement }}</section>',
    files: [
      {
        path: 'portal/views.py',
        content: `from django.shortcuts import render

def banner_view(request):
    announcement = request.GET.get("msg", "")
    return render(request, "portal/banner.html", {"announcement": announcement})
`,
      },
      {
        path: 'portal/templates/portal/banner.html',
        content: `<section class="alert">{{ announcement }}</section>\n`,
      },
    ],
  },
  {
    id: 'PYS2-27-DJANGO-JSON-SCRIPT-CLEAN',
    title: 'Safe Django template data passing with |json_script',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'django-json-script-safe',
    description: 'Django template uses {{ username|json_script:"user-data" }} to safely pass data to JS.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYS2-25-DJANGO-TMPL-SCRIPT-JS-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'dash/templates/dash/index.html',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: '{{ username|json_script:"user-data" }}',
    files: [
      {
        path: 'dash/views.py',
        content: `from django.shortcuts import render

def dashboard(request):
    username = request.GET.get("user", "")
    return render(request, "dash/index.html", {"username": username})
`,
      },
      {
        path: 'dash/templates/dash/index.html',
        content: `<div>{{ username|json_script:"user-data" }}</div>\n`,
      },
    ],
  },
  {
    id: 'PYS2-28-DJANGO-FORMAT-HTML-CLEAN',
    title: 'Safe Django format_html() rendering in template',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'django-format-html-safe',
    description: 'Django view formats HTML safely via format_html("<b>{}</b>", snippet).',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYS2-23-DJANGO-TMPL-MARK-SAFE-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'docs/templates/docs/preview.html',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'format_html("<b>{}</b>", snippet)',
    files: [
      {
        path: 'docs/views.py',
        content: `from django.shortcuts import render
from django.utils.html import format_html

def preview_doc(request):
    snippet = request.GET.get("snippet", "")
    return render(request, "docs/preview.html", {"html_preview": format_html("<b>{}</b>", snippet)})
`,
      },
      {
        path: 'docs/templates/docs/preview.html',
        content: `<div class="preview">{{ html_preview }}</div>\n`,
      },
    ],
  },

  // ============================================================================
  // 4. PYTHON XXE & UNSAFE XML PARSING (10 cases: 6 vuln, 4 clean)
  // ============================================================================
  {
    id: 'PYS2-29-XXE-LXML-RESOLVE-ENTITIES-XFILE-VULN',
    title: 'Cross-file lxml.etree XXE with resolve_entities=True parser factory',
    category: 'XML External Entity (XXE)',
    subcategory: 'lxml-resolve-entities-xfile',
    description: 'Flask route passes request.data to service using lxml.etree.XMLParser(resolve_entities=True, no_network=False).',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYS2-35-XXE-LXML-HARDENED-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'services/xml_importer.py',
    expectedRuleIds: ['PY-XXE'],
    expectedVulnFamilies: ['xxe'],
    expectedCwe: 'CWE-611',
    expectedEvidence: 'etree.fromstring(raw_xml, parser=parser)',
    files: [
      {
        path: 'app.py',
        content: `from flask import Flask, request, jsonify
from services.xml_importer import parse_invoice_xml

app = Flask(__name__)

@app.post("/import/xml")
def import_xml():
    data = request.data
    info = parse_invoice_xml(data)
    return jsonify(info)
`,
      },
      {
        path: 'services/xml_config.py',
        content: `from lxml import etree

def build_xml_parser():
    return etree.XMLParser(resolve_entities=True, load_dtd=True, no_network=False)
`,
      },
      {
        path: 'services/xml_importer.py',
        content: `from lxml import etree
from .xml_config import build_xml_parser

def parse_invoice_xml(raw_xml: bytes):
    parser = build_xml_parser()
    root = etree.fromstring(raw_xml, parser=parser)
    return {"tag": root.tag}
`,
      },
    ],
  },
  {
    id: 'PYS2-30-XXE-LXML-DEFAULT-VULN',
    title: 'Unhardened lxml.etree.fromstring() on untrusted Django request.body',
    category: 'XML External Entity (XXE)',
    subcategory: 'lxml-default-parser',
    description: 'Django view parses request.body with default lxml.etree.fromstring without explicit hardened XMLParser.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYS2-35-XXE-LXML-HARDENED-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'feeds/views.py',
    expectedRuleIds: ['PY-XXE'],
    expectedVulnFamilies: ['xxe'],
    expectedCwe: 'CWE-611',
    expectedEvidence: 'etree.fromstring(request.body)',
    files: [
      {
        path: 'feeds/views.py',
        content: `from django.http import JsonResponse
from lxml import etree

def ingest_feed(request):
    root = etree.fromstring(request.body)
    return JsonResponse({"root": root.tag})
`,
      },
    ],
  },
  {
    id: 'PYS2-31-XXE-SAX-FEATURE-TRUE-VULN',
    title: 'xml.sax parser with feature_external_ges explicitly enabled',
    category: 'XML External Entity (XXE)',
    subcategory: 'xml-sax-external-ges-true',
    description: 'Flask route parses uploaded XML with xml.sax parser configured with feature_external_ges=True.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYS2-36-XXE-SAX-HARDENED-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'app.py',
    expectedRuleIds: ['PY-XXE'],
    expectedVulnFamilies: ['xxe'],
    expectedCwe: 'CWE-611',
    expectedEvidence: 'parser.setFeature(xml.sax.handler.feature_external_ges, True)',
    files: [
      {
        path: 'app.py',
        content: `import io
import xml.sax
import xml.sax.handler
from flask import Flask, request

app = Flask(__name__)

@app.post("/sax")
def parse_sax():
    raw = request.data
    parser = xml.sax.make_parser()
    parser.setFeature(xml.sax.handler.feature_external_ges, True)
    parser.parse(io.BytesIO(raw))
    return "ok"
`,
      },
    ],
  },
  {
    id: 'PYS2-32-XXE-ELEMENTTREE-DOS-VULN',
    title: 'Unsafe stdlib xml.etree.ElementTree.fromstring on untrusted FastAPI payload',
    category: 'XML External Entity (XXE)',
    subcategory: 'stdlib-elementtree-dos',
    description: 'FastAPI endpoint parses untrusted XML with stdlib ElementTree (vulnerable to entity expansion DoS).',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYS2-37-XXE-DEFUSEDXML-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'api/xml_routes.py',
    expectedRuleIds: ['PY-XXE'],
    expectedVulnFamilies: ['xxe'],
    expectedCwe: 'CWE-776',
    expectedEvidence: 'ET.fromstring(body)',
    files: [
      {
        path: 'api/xml_routes.py',
        content: `import xml.etree.ElementTree as ET
from fastapi import FastAPI, Request

app = FastAPI()

@app.post("/parse")
async def parse_payload(request: Request):
    body = await request.body()
    tree = ET.fromstring(body)
    return {"tag": tree.tag}
`,
      },
    ],
  },
  {
    id: 'PYS2-33-XXE-MINIDOM-DOS-VULN',
    title: 'Unsafe stdlib xml.dom.minidom.parseString on untrusted Flask request',
    category: 'XML External Entity (XXE)',
    subcategory: 'stdlib-minidom-dos',
    description: 'Flask endpoint parses untrusted form XML using xml.dom.minidom.parseString.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYS2-37-XXE-DEFUSEDXML-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'app.py',
    expectedRuleIds: ['PY-XXE'],
    expectedVulnFamilies: ['xxe'],
    expectedCwe: 'CWE-776',
    expectedEvidence: 'minidom.parseString(xml_text)',
    files: [
      {
        path: 'app.py',
        content: `from xml.dom import minidom
from flask import Flask, request

app = Flask(__name__)

@app.post("/dom")
def dom_parse():
    xml_text = request.form.get("xml", "")
    doc = minidom.parseString(xml_text)
    return doc.documentElement.tagName
`,
      },
    ],
  },
  {
    id: 'PYS2-34-XXE-EXPAT-EXT-HANDLER-VULN',
    title: 'xml.parsers.expat with ExternalEntityRefHandler enabled',
    category: 'XML External Entity (XXE)',
    subcategory: 'expat-external-entity-handler',
    description: 'Expat parser attaches ExternalEntityRefHandler and parses untrusted HTTP request body.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYS2-37-XXE-DEFUSEDXML-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'app.py',
    expectedRuleIds: ['PY-XXE'],
    expectedVulnFamilies: ['xxe'],
    expectedCwe: 'CWE-611',
    expectedEvidence: 'parser.ExternalEntityRefHandler = handle_entity',
    files: [
      {
        path: 'app.py',
        content: `from xml.parsers import expat
from flask import Flask, request

app = Flask(__name__)

def handle_entity(ctx, base, sysid, pubid):
    return 1

@app.post("/expat")
def expat_route():
    payload = request.data
    parser = expat.ParserCreate()
    parser.ExternalEntityRefHandler = handle_entity
    parser.Parse(payload, True)
    return "parsed"
`,
      },
    ],
  },
  {
    id: 'PYS2-35-XXE-LXML-HARDENED-CLEAN',
    title: 'Safe hardened lxml.etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True)',
    category: 'XML External Entity (XXE)',
    subcategory: 'lxml-hardened-safe',
    description: 'Cross-file XML parser explicitly disables entity resolution, DTD loading, and network access.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYS2-29-XXE-LXML-RESOLVE-ENTITIES-XFILE-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'services/xml_importer.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True)',
    files: [
      {
        path: 'app.py',
        content: `from flask import Flask, request, jsonify
from services.xml_importer import parse_invoice_xml

app = Flask(__name__)

@app.post("/import/xml")
def import_xml():
    return jsonify(parse_invoice_xml(request.data))
`,
      },
      {
        path: 'services/xml_importer.py',
        content: `from lxml import etree

SAFE_PARSER = etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True)

def parse_invoice_xml(raw_xml: bytes):
    root = etree.fromstring(raw_xml, parser=SAFE_PARSER)
    return {"tag": root.tag}
`,
      },
    ],
  },
  {
    id: 'PYS2-36-XXE-SAX-HARDENED-CLEAN',
    title: 'Safe xml.sax parser with feature_external_ges=False',
    category: 'XML External Entity (XXE)',
    subcategory: 'xml-sax-hardened-safe',
    description: 'SAX parser explicitly disables external general entities before parsing untrusted input.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYS2-31-XXE-SAX-FEATURE-TRUE-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'app.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'parser.setFeature(xml.sax.handler.feature_external_ges, False)',
    files: [
      {
        path: 'app.py',
        content: `import io
import xml.sax
import xml.sax.handler
from flask import Flask, request

app = Flask(__name__)

@app.post("/sax")
def parse_sax():
    raw = request.data
    parser = xml.sax.make_parser()
    parser.setFeature(xml.sax.handler.feature_external_ges, False)
    parser.setFeature(xml.sax.handler.feature_external_pes, False)
    parser.parse(io.BytesIO(raw))
    return "ok"
`,
      },
    ],
  },
  {
    id: 'PYS2-37-XXE-DEFUSEDXML-CLEAN',
    title: 'Safe XML parsing with defusedxml.ElementTree',
    category: 'XML External Entity (XXE)',
    subcategory: 'defusedxml-safe',
    description: 'FastAPI endpoint uses defusedxml.ElementTree.fromstring on untrusted request body.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYS2-32-XXE-ELEMENTTREE-DOS-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'api/xml_routes.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'defusedxml.ElementTree.fromstring(body)',
    files: [
      {
        path: 'api/xml_routes.py',
        content: `from defusedxml import ElementTree as ET
from fastapi import FastAPI, Request

app = FastAPI()

@app.post("/parse")
async def parse_payload(request: Request):
    body = await request.body()
    tree = ET.fromstring(body)
    return {"tag": tree.tag}
`,
      },
    ],
  },
  {
    id: 'PYS2-38-XXE-STATIC-CONSTANT-XML-CLEAN',
    title: 'Safe parsing of hardcoded static XML constant',
    category: 'XML External Entity (XXE)',
    subcategory: 'constant-xml-safe',
    description: 'ElementTree parses an internal constant XML string with no untrusted user input.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYS2-32-XXE-ELEMENTTREE-DOS-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'config/loader.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'ET.fromstring("<config><mode>strict</mode></config>")',
    files: [
      {
        path: 'config/loader.py',
        content: `import xml.etree.ElementTree as ET

def load_defaults():
    return ET.fromstring("<config><mode>strict</mode></config>")
`,
      },
    ],
  },
];
