/**
 * Phase 10 — Independent Blind Held-Out Python Corpus (`python-heldout-v2`).
 *
 * GOVERNANCE INVARIANT:
 *   - Authored independently as 32 unseen multi-file realistic Python applications
 *     (16 vulnerable + 16 clean negative controls) across:
 *       * Jinja2 / Flask template security (8 cases: 4 vuln, 4 clean)
 *       * Django Templates security (6 cases: 3 vuln, 3 clean)
 *       * Python XXE & unsafe XML parsing (8 cases: 4 vuln, 4 clean)
 *       * Generalized Django & Python SQL injection (6 cases: 3 vuln, 3 clean)
 *       * Cross-file multi-module taint & authorization controls (4 cases: 2 vuln, 2 clean)
 *   - Frozen with SHA-256 manifest BEFORE evaluation execution.
 *   - NEVER inspected for rule tuning or modified after evaluation!
 *   - Single blind evaluation pass reported honestly (including any misses or false positives).
 */

import type { SyntheticFixtureCase } from '../../types';

export const PYTHON_HELDOUT_V2_CORPUS: SyntheticFixtureCase[] = [
  // ============================================================================
  // A. JINJA2 / FLASK TEMPLATES (8 cases: 4 vuln, 4 clean)
  // ============================================================================
  {
    id: 'PYHO2-01-JINJA-SAFE-MACRO-VULN',
    title: 'Flask Jinja2 XSS through included macro rendering |safe',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja2-macro-safe-xfile',
    description: 'Flask blueprint passes untrusted summary via view helper into template calling macro using |safe.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO2-05-JINJA-AUTOESCAPE-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'templates/summary.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: '{{ summary|safe }}',
    files: [
      {
        path: 'tickets/routes.py',
        content: `from flask import Blueprint, request, render_template
from .presenters import prepare_ticket

bp = Blueprint("tickets", __name__)

@bp.get("/ticket")
def ticket_page():
    summary = request.args.get("summary", "")
    data = prepare_ticket(summary)
    return render_template("summary.html", **data)
`,
      },
      {
        path: 'tickets/presenters.py',
        content: `def prepare_ticket(summary: str):
    return {"summary": summary}
`,
      },
      {
        path: 'templates/summary.html',
        content: `{% macro render_box(val) %}<div class="box">{{ val|safe }}</div>{% endmacro %}
<main>{{ render_box(summary) }}</main>
`,
      },
    ],
  },
  {
    id: 'PYHO2-02-JINJA-ENV-DISABLED-AUTOESCAPE-VULN',
    title: 'Jinja2 Environment(autoescape=False) in multi-file email renderer',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja2-env-autoescape-off',
    description: 'Flask route invokes renderer module using Environment(autoescape=False) with untrusted greeting.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO2-06-JINJA-ENV-AUTOESCAPE-TRUE-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'templates/invite.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS', 'PY-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: 'Environment(loader=FileSystemLoader("templates"), autoescape=False)',
    files: [
      {
        path: 'web/views.py',
        content: `from flask import Flask, request
from mailer.render import render_invite

app = Flask(__name__)

@app.post("/invite")
def invite():
    guest = request.form.get("guest", "")
    return render_invite(guest)
`,
      },
      {
        path: 'mailer/render.py',
        content: `from jinja2 import Environment, FileSystemLoader

mail_env = Environment(loader=FileSystemLoader("templates"), autoescape=False)

def render_invite(guest_name: str) -> str:
    return mail_env.get_template("invite.html").render(guest=guest_name)
`,
      },
      {
        path: 'templates/invite.html',
        content: `<p>Welcome, {{ guest }}!</p>\n`,
      },
    ],
  },
  {
    id: 'PYHO2-03-JINJA-HREF-UNVALIDATED-VULN',
    title: 'Flask Jinja2 URL XSS via unvalidated callback link in <a href>',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja2-url-attr',
    description: 'Untrusted docs_url query param rendered directly into <a href="{{ docs_url }}">.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO2-07-JINJA-HREF-VALIDATED-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'templates/help.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: '<a href="{{ docs_url }}">Read documentation</a>',
    files: [
      {
        path: 'helpdesk/app.py',
        content: `from flask import Flask, request, render_template

app = Flask(__name__)

@app.get("/help")
def help_view():
    docs_url = request.args.get("docs", "")
    return render_template("help.html", docs_url=docs_url)
`,
      },
      {
        path: 'templates/help.html',
        content: `<nav><a href="{{ docs_url }}">Read documentation</a></nav>\n`,
      },
    ],
  },
  {
    id: 'PYHO2-04-JINJA-INLINE-SCRIPT-VULN',
    title: 'Flask Jinja2 JS context XSS inside inline <script> config',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja2-inline-script',
    description: 'Untrusted filter keyword embedded in inline JavaScript without |tojson.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO2-08-JINJA-TOJSON-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'templates/analytics.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: '<script>window.__FILTER__ = "{{ filter_term }}";</script>',
    files: [
      {
        path: 'analytics/app.py',
        content: `from flask import Flask, request, render_template

app = Flask(__name__)

@app.get("/analytics")
def analytics():
    term = request.args.get("filter", "")
    return render_template("analytics.html", filter_term=term)
`,
      },
      {
        path: 'templates/analytics.html',
        content: `<html><body><script>window.__FILTER__ = "{{ filter_term }}";</script></body></html>\n`,
      },
    ],
  },
  {
    id: 'PYHO2-05-JINJA-AUTOESCAPE-CLEAN',
    title: 'Safe Flask Jinja2 template with default HTML autoescaping',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja2-autoescape-clean',
    description: 'Untrusted summary rendered inside standard autoescaped HTML text.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO2-01-JINJA-SAFE-MACRO-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'templates/summary.html',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: '<div class="box">{{ summary }}</div>',
    files: [
      {
        path: 'tickets/routes.py',
        content: `from flask import Blueprint, request, render_template

bp = Blueprint("tickets", __name__)

@bp.get("/ticket")
def ticket_page():
    summary = request.args.get("summary", "")
    return render_template("summary.html", summary=summary)
`,
      },
      {
        path: 'templates/summary.html',
        content: `<main><div class="box">{{ summary }}</div></main>\n`,
      },
    ],
  },
  {
    id: 'PYHO2-06-JINJA-ENV-AUTOESCAPE-TRUE-CLEAN',
    title: 'Safe Jinja2 Environment(autoescape=True) email renderer',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja2-env-autoescape-true-clean',
    description: 'Jinja2 Environment explicitly sets autoescape=True for HTML templates.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO2-02-JINJA-ENV-DISABLED-AUTOESCAPE-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'templates/invite.html',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'Environment(loader=FileSystemLoader("templates"), autoescape=True)',
    files: [
      {
        path: 'web/views.py',
        content: `from flask import Flask, request
from mailer.render import render_invite

app = Flask(__name__)

@app.post("/invite")
def invite():
    guest = request.form.get("guest", "")
    return render_invite(guest)
`,
      },
      {
        path: 'mailer/render.py',
        content: `from jinja2 import Environment, FileSystemLoader

mail_env = Environment(loader=FileSystemLoader("templates"), autoescape=True)

def render_invite(guest_name: str) -> str:
    return mail_env.get_template("invite.html").render(guest=guest_name)
`,
      },
      {
        path: 'templates/invite.html',
        content: `<p>Welcome, {{ guest }}!</p>\n`,
      },
    ],
  },
  {
    id: 'PYHO2-07-JINJA-HREF-VALIDATED-CLEAN',
    title: 'Safe Flask Jinja2 href after https:// scheme validation',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja2-href-validated-clean',
    description: 'Route enforces docs_url.startswith("https://") before rendering href attribute.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO2-03-JINJA-HREF-UNVALIDATED-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'templates/help.html',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'if not docs_url.startswith("https://"): return "Bad link", 400',
    files: [
      {
        path: 'helpdesk/app.py',
        content: `from flask import Flask, request, render_template

app = Flask(__name__)

@app.get("/help")
def help_view():
    docs_url = request.args.get("docs", "")
    if not docs_url.startswith("https://"):
        return "Bad link", 400
    return render_template("help.html", docs_url=docs_url)
`,
      },
      {
        path: 'templates/help.html',
        content: `<nav><a href="{{ docs_url }}">Read documentation</a></nav>\n`,
      },
    ],
  },
  {
    id: 'PYHO2-08-JINJA-TOJSON-CLEAN',
    title: 'Safe Flask Jinja2 inline script variable using |tojson',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'jinja2-tojson-clean',
    description: 'Untrusted filter term serialized with Jinja2 |tojson inside <script>.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO2-04-JINJA-INLINE-SCRIPT-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'templates/analytics.html',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'window.__FILTER__ = {{ filter_term|tojson }};',
    files: [
      {
        path: 'analytics/app.py',
        content: `from flask import Flask, request, render_template

app = Flask(__name__)

@app.get("/analytics")
def analytics():
    term = request.args.get("filter", "")
    return render_template("analytics.html", filter_term=term)
`,
      },
      {
        path: 'templates/analytics.html',
        content: `<html><body><script>window.__FILTER__ = {{ filter_term|tojson }};</script></body></html>\n`,
      },
    ],
  },

  // ============================================================================
  // B. DJANGO TEMPLATES (6 cases: 3 vuln, 3 clean)
  // ============================================================================
  {
    id: 'PYHO2-09-DJANGO-TMPL-AUTOESCAPE-OFF-XFILE-VULN',
    title: 'Django template XSS via extends + {% autoescape off %}',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'django-extends-autoescape-off',
    description: 'Django view passes untrusted review comment through helper into template disabling autoescape.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO2-12-DJANGO-TMPL-SAFE-AUTOESCAPE-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'reviews/templates/reviews/detail.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: '{% autoescape off %}{{ comment }}{% endautoescape %}',
    files: [
      {
        path: 'reviews/views.py',
        content: `from django.shortcuts import render
from .context import build_review_ctx

def review_detail(request):
    comment = request.GET.get("comment", "")
    return render(request, "reviews/detail.html", build_review_ctx(comment))
`,
      },
      {
        path: 'reviews/context.py',
        content: `def build_review_ctx(comment: str):
    return {"comment": comment}
`,
      },
      {
        path: 'reviews/templates/reviews/base.html',
        content: `<html><body>{% block main %}{% endblock %}</body></html>\n`,
      },
      {
        path: 'reviews/templates/reviews/detail.html',
        content: `{% extends "reviews/base.html" %}
{% block main %}
  {% autoescape off %}<p>{{ comment }}</p>{% endautoescape %}
{% endblock %}
`,
      },
    ],
  },
  {
    id: 'PYHO2-10-DJANGO-TMPL-SAFE-FILTER-VULN',
    title: 'Django template XSS via {{ changelog|safe }}',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'django-safe-filter',
    description: 'Django view renders untrusted release notes with |safe.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO2-12-DJANGO-TMPL-SAFE-AUTOESCAPE-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'releases/templates/releases/notes.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: '{{ changelog|safe }}',
    files: [
      {
        path: 'releases/views.py',
        content: `from django.shortcuts import render

def release_notes(request):
    changelog = request.POST.get("changelog", "")
    return render(request, "releases/notes.html", {"changelog": changelog})
`,
      },
      {
        path: 'releases/templates/releases/notes.html',
        content: `<article>{{ changelog|safe }}</article>\n`,
      },
    ],
  },
  {
    id: 'PYHO2-11-DJANGO-TMPL-EVENT-HANDLER-VULN',
    title: 'Django template XSS inside inline onclick event handler',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'django-onclick-handler',
    description: 'Untrusted item_name interpolated inside button onclick JavaScript attribute.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO2-13-DJANGO-TMPL-JSON-SCRIPT-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'shop/templates/shop/item.html',
    expectedRuleIds: ['PY-TEMPLATE-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: '<button onclick="trackItem(\'{{ item_name }}\')">Buy</button>',
    files: [
      {
        path: 'shop/views.py',
        content: `from django.shortcuts import render

def item_view(request):
    item_name = request.GET.get("name", "")
    return render(request, "shop/item.html", {"item_name": item_name})
`,
      },
      {
        path: 'shop/templates/shop/item.html',
        content: `<button onclick="trackItem('{{ item_name }}')">Buy</button>\n`,
      },
    ],
  },
  {
    id: 'PYHO2-12-DJANGO-TMPL-SAFE-AUTOESCAPE-CLEAN',
    title: 'Safe Django template rendering untrusted comment with default autoescape',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'django-autoescape-clean',
    description: 'Standard Django template escaping protects HTML body rendering.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO2-09-DJANGO-TMPL-AUTOESCAPE-OFF-XFILE-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'reviews/templates/reviews/detail.html',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: '<p>{{ comment }}</p>',
    files: [
      {
        path: 'reviews/views.py',
        content: `from django.shortcuts import render

def review_detail(request):
    comment = request.GET.get("comment", "")
    return render(request, "reviews/detail.html", {"comment": comment})
`,
      },
      {
        path: 'reviews/templates/reviews/detail.html',
        content: `<section><p>{{ comment }}</p></section>\n`,
      },
    ],
  },
  {
    id: 'PYHO2-13-DJANGO-TMPL-JSON-SCRIPT-CLEAN',
    title: 'Safe Django template using json_script filter for JS data',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'django-json-script-clean',
    description: 'Django view passes untrusted item_name safely via {{ item_name|json_script:"item-meta" }}.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO2-11-DJANGO-TMPL-EVENT-HANDLER-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'shop/templates/shop/item.html',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: '{{ item_name|json_script:"item-meta" }}',
    files: [
      {
        path: 'shop/views.py',
        content: `from django.shortcuts import render

def item_view(request):
    item_name = request.GET.get("name", "")
    return render(request, "shop/item.html", {"item_name": item_name})
`,
      },
      {
        path: 'shop/templates/shop/item.html',
        content: `<div>{{ item_name|json_script:"item-meta" }}</div>\n`,
      },
    ],
  },
  {
    id: 'PYHO2-14-DJANGO-TMPL-HTML-ESCAPE-CLEAN',
    title: 'Safe Django view using html.escape() prior to mark_safe()',
    category: 'Cross-Site Scripting (XSS)',
    subcategory: 'django-html-escape-clean',
    description: 'User input is escaped via html.escape() before wrapping in mark_safe().',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO2-10-DJANGO-TMPL-SAFE-FILTER-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'releases/views.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'mark_safe(html.escape(changelog))',
    files: [
      {
        path: 'releases/views.py',
        content: `import html
from django.shortcuts import render
from django.utils.safestring import mark_safe

def release_notes(request):
    changelog = request.POST.get("changelog", "")
    safe_notes = mark_safe(html.escape(changelog))
    return render(request, "releases/notes.html", {"changelog": safe_notes})
`,
      },
      {
        path: 'releases/templates/releases/notes.html',
        content: `<article>{{ changelog }}</article>\n`,
      },
    ],
  },

  // ============================================================================
  // C. PYTHON XXE & UNSAFE XML PARSING (8 cases: 4 vuln, 4 clean)
  // ============================================================================
  {
    id: 'PYHO2-15-XXE-LXML-CROSSFILE-FACTORY-VULN',
    title: 'FastAPI cross-file lxml.etree XXE via shared unsafe XMLParser',
    category: 'XML External Entity (XXE)',
    subcategory: 'fastapi-lxml-factory-xxe',
    description: 'FastAPI route reads request.body() and passes it to service using imported unsafe XMLParser(resolve_entities=True).',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO2-19-XXE-LXML-SAFE-FACTORY-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'shipments/parser.py',
    expectedRuleIds: ['PY-XXE'],
    expectedVulnFamilies: ['xxe'],
    expectedCwe: 'CWE-611',
    expectedEvidence: 'etree.fromstring(xml_bytes, parser=UNSAFE_PARSER)',
    files: [
      {
        path: 'shipments/api.py',
        content: `from fastapi import FastAPI, Request
from .parser import parse_manifest

app = FastAPI()

@app.post("/shipments/manifest")
async def upload_manifest(request: Request):
    raw = await request.body()
    return parse_manifest(raw)
`,
      },
      {
        path: 'shipments/xml_settings.py',
        content: `from lxml import etree

UNSAFE_PARSER = etree.XMLParser(resolve_entities=True, no_network=False)
`,
      },
      {
        path: 'shipments/parser.py',
        content: `from lxml import etree
from .xml_settings import UNSAFE_PARSER

def parse_manifest(xml_bytes: bytes):
    root = etree.fromstring(xml_bytes, parser=UNSAFE_PARSER)
    return {"shipment": root.tag}
`,
      },
    ],
  },
  {
    id: 'PYHO2-16-XXE-SAX-PARSESTRING-VULN',
    title: 'Django cross-file xml.sax.parseString on untrusted XML body',
    category: 'XML External Entity (XXE)',
    subcategory: 'django-sax-parsestring-xxe',
    description: 'Django view sends request.body to helper calling xml.sax.parseString without disabling external entities.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO2-20-XXE-DEFUSED-SAX-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'edi/reader.py',
    expectedRuleIds: ['PY-XXE'],
    expectedVulnFamilies: ['xxe'],
    expectedCwe: 'CWE-611',
    expectedEvidence: 'xml.sax.parseString(raw_body, handler)',
    files: [
      {
        path: 'edi/views.py',
        content: `from django.http import JsonResponse
from .reader import ingest_edi

def edi_webhook(request):
    ingest_edi(request.body)
    return JsonResponse({"status": "accepted"})
`,
      },
      {
        path: 'edi/reader.py',
        content: `import xml.sax

class EdiHandler(xml.sax.ContentHandler):
    pass

def ingest_edi(raw_body: bytes):
    xml.sax.parseString(raw_body, EdiHandler())
`,
      },
    ],
  },
  {
    id: 'PYHO2-17-XXE-PULLDOM-DOS-VULN',
    title: 'Flask xml.dom.pulldom.parseString on untrusted payload',
    category: 'XML External Entity (XXE)',
    subcategory: 'flask-pulldom-dos',
    description: 'Flask endpoint streams untrusted XML using stdlib xml.dom.pulldom.parseString.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO2-21-XXE-DEFUSED-ET-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'svg/routes.py',
    expectedRuleIds: ['PY-XXE'],
    expectedVulnFamilies: ['xxe'],
    expectedCwe: 'CWE-776',
    expectedEvidence: 'pulldom.parseString(svg_payload)',
    files: [
      {
        path: 'svg/routes.py',
        content: `from xml.dom import pulldom
from flask import Flask, request

app = Flask(__name__)

@app.post("/svg/inspect")
def inspect_svg():
    svg_payload = request.data.decode("utf-8")
    events = pulldom.parseString(svg_payload)
    return {"events": len(list(events))}
`,
      },
    ],
  },
  {
    id: 'PYHO2-18-XXE-LXML-DEFAULT-FEED-VULN',
    title: 'External HTTP RSS feed parsed with unhardened lxml.etree.fromstring',
    category: 'XML External Entity (XXE)',
    subcategory: 'external-feed-lxml-xxe',
    description: 'Worker fetches external XML via requests.get().content and parses via default lxml.etree.fromstring().',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO2-22-XXE-CONSTANT-CONFIG-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'syndication/fetcher.py',
    expectedRuleIds: ['PY-XXE'],
    expectedVulnFamilies: ['xxe'],
    expectedCwe: 'CWE-611',
    expectedEvidence: 'etree.fromstring(resp.content)',
    files: [
      {
        path: 'syndication/fetcher.py',
        content: `import requests
from lxml import etree

def pull_partner_feed():
    resp = requests.get("https://partner.example.com/feed.xml", timeout=5)
    root = etree.fromstring(resp.content)
    return root.tag
`,
      },
    ],
  },
  {
    id: 'PYHO2-19-XXE-LXML-SAFE-FACTORY-CLEAN',
    title: 'Safe FastAPI cross-file lxml.etree using hardened XMLParser factory',
    category: 'XML External Entity (XXE)',
    subcategory: 'fastapi-lxml-hardened-clean',
    description: 'Shared factory builds XMLParser(resolve_entities=False, load_dtd=False, no_network=True).',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO2-15-XXE-LXML-CROSSFILE-FACTORY-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'shipments/parser.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True)',
    files: [
      {
        path: 'shipments/api.py',
        content: `from fastapi import FastAPI, Request
from .parser import parse_manifest

app = FastAPI()

@app.post("/shipments/manifest")
async def upload_manifest(request: Request):
    raw = await request.body()
    return parse_manifest(raw)
`,
      },
      {
        path: 'shipments/xml_settings.py',
        content: `from lxml import etree

def get_safe_parser():
    return etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True)
`,
      },
      {
        path: 'shipments/parser.py',
        content: `from lxml import etree
from .xml_settings import get_safe_parser

def parse_manifest(xml_bytes: bytes):
    parser = get_safe_parser()
    root = etree.fromstring(xml_bytes, parser=parser)
    return {"shipment": root.tag}
`,
      },
    ],
  },
  {
    id: 'PYHO2-20-XXE-DEFUSED-SAX-CLEAN',
    title: 'Safe Django XML parsing with defusedxml.sax.parseString',
    category: 'XML External Entity (XXE)',
    subcategory: 'django-defused-sax-clean',
    description: 'EDI reader uses defusedxml.sax.parseString to safely reject DTDs and external entities.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO2-16-XXE-SAX-PARSESTRING-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'edi/reader.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'defused_sax.parseString(raw_body, EdiHandler())',
    files: [
      {
        path: 'edi/views.py',
        content: `from django.http import JsonResponse
from .reader import ingest_edi

def edi_webhook(request):
    ingest_edi(request.body)
    return JsonResponse({"status": "accepted"})
`,
      },
      {
        path: 'edi/reader.py',
        content: `from defusedxml import sax as defused_sax
import xml.sax

class EdiHandler(xml.sax.ContentHandler):
    pass

def ingest_edi(raw_body: bytes):
    defused_sax.parseString(raw_body, EdiHandler())
`,
      },
    ],
  },
  {
    id: 'PYHO2-21-XXE-DEFUSED-ET-CLEAN',
    title: 'Safe Flask XML parsing with defusedxml.ElementTree',
    category: 'XML External Entity (XXE)',
    subcategory: 'flask-defused-et-clean',
    description: 'Flask endpoint uses defusedxml.ElementTree.fromstring on untrusted request.data.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO2-17-XXE-PULLDOM-DOS-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'svg/routes.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'ET.fromstring(request.data)',
    files: [
      {
        path: 'svg/routes.py',
        content: `from defusedxml import ElementTree as ET
from flask import Flask, request

app = Flask(__name__)

@app.post("/svg/inspect")
def inspect_svg():
    root = ET.fromstring(request.data)
    return {"tag": root.tag}
`,
      },
    ],
  },
  {
    id: 'PYHO2-22-XXE-CONSTANT-CONFIG-CLEAN',
    title: 'Safe lxml.etree parsing of hardcoded internal XML constant',
    category: 'XML External Entity (XXE)',
    subcategory: 'constant-lxml-clean',
    description: 'Internal constant XML literal parsed without any untrusted input.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO2-18-XXE-LXML-DEFAULT-FEED-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'syndication/defaults.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'etree.fromstring(b"<feed><title>Default</title></feed>")',
    files: [
      {
        path: 'syndication/defaults.py',
        content: `from lxml import etree

def default_feed_root():
    return etree.fromstring(b"<feed><title>Default</title></feed>")
`,
      },
    ],
  },

  // ============================================================================
  // D. GENERALIZED DJANGO & PYTHON SQLI (6 cases: 3 vuln, 3 clean)
  // ============================================================================
  {
    id: 'PYHO2-23-SQLI-DJANGO-IMPORTED-BUILDER-VULN',
    title: 'Django cross-file SQLi via imported query builder using .format()',
    category: 'SQL Injection',
    subcategory: 'django-imported-builder-format',
    description: 'Django view sends query param through sql_builder.build_ledger_query() into cursor.execute().',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO2-26-SQLI-DJANGO-PARAM-REPO-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'ledger/repo.py',
    expectedRuleIds: ['PY-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedCwe: 'CWE-89',
    expectedEvidence: 'cursor.execute(sql)',
    files: [
      {
        path: 'ledger/views.py',
        content: `from django.http import JsonResponse
from .repo import query_ledger

def ledger_view(request):
    dept = request.GET.get("dept", "")
    return JsonResponse({"rows": query_ledger(dept)})
`,
      },
      {
        path: 'ledger/sql_builder.py',
        content: `BASE_SQL = "SELECT id, amount FROM ledger_entries WHERE department = '{}'"

def build_ledger_query(dept: str) -> str:
    return BASE_SQL.format(dept)
`,
      },
      {
        path: 'ledger/repo.py',
        content: `from django.db import connection
from .sql_builder import build_ledger_query

def query_ledger(dept: str):
    sql = build_ledger_query(dept)
    with connection.cursor() as cursor:
        cursor.execute(sql)
        return cursor.fetchall()
`,
      },
    ],
  },
  {
    id: 'PYHO2-24-SQLI-DJANGO-RAW-PERCENT-VULN',
    title: 'Django Model.objects.raw() with % string formatting',
    category: 'SQL Injection',
    subcategory: 'django-model-raw-percent',
    description: 'Django view formats untrusted city via % into Warehouse.objects.raw().',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO2-27-SQLI-DJANGO-RAW-PARAM-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'inventory/views.py',
    expectedRuleIds: ['PY-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedCwe: 'CWE-89',
    expectedEvidence: 'Warehouse.objects.raw("SELECT * FROM inventory_warehouse WHERE city = \'%s\'" % city)',
    files: [
      {
        path: 'inventory/views.py',
        content: `from django.http import JsonResponse
from .models import Warehouse

def warehouses_by_city(request):
    city = request.GET.get("city", "")
    items = list(Warehouse.objects.raw("SELECT * FROM inventory_warehouse WHERE city = '%s'" % city))
    return JsonResponse({"count": len(items)})
`,
      },
    ],
  },
  {
    id: 'PYHO2-25-SQLI-FLASK-SQLALCHEMY-AUGASSIGN-VULN',
    title: 'Flask SQLAlchemy text() SQLi built via += across branches',
    category: 'SQL Injection',
    subcategory: 'flask-sqlalchemy-augassign',
    description: 'Flask endpoint appends user-controlled filter via += and executes with sqlalchemy.text().',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO2-28-SQLI-FLASK-SQLALCHEMY-PARAM-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'reports/dao.py',
    expectedRuleIds: ['PY-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedCwe: 'CWE-89',
    expectedEvidence: 'db.session.execute(text(q))',
    files: [
      {
        path: 'reports/routes.py',
        content: `from flask import Blueprint, request, jsonify
from .dao import fetch_reports

bp = Blueprint("reports", __name__)

@bp.get("/reports")
def list_reports():
    owner = request.args.get("owner")
    return jsonify({"reports": fetch_reports(owner)})
`,
      },
      {
        path: 'reports/dao.py',
        content: `from sqlalchemy import text
from .db import db

def fetch_reports(owner):
    q = "SELECT id, title FROM reports WHERE archived = 0"
    if owner:
        q += " AND owner = '" + owner + "'"
    return db.session.execute(text(q)).fetchall()
`,
      },
    ],
  },
  {
    id: 'PYHO2-26-SQLI-DJANGO-PARAM-REPO-CLEAN',
    title: 'Safe Django cross-file cursor.execute with bind parameters',
    category: 'SQL Injection',
    subcategory: 'django-param-repo-clean',
    description: 'Django repository executes constant SQL string with bind parameter list.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO2-23-SQLI-DJANGO-IMPORTED-BUILDER-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'ledger/repo.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'cursor.execute("SELECT id, amount FROM ledger_entries WHERE department = %s", [dept])',
    files: [
      {
        path: 'ledger/views.py',
        content: `from django.http import JsonResponse
from .repo import query_ledger

def ledger_view(request):
    dept = request.GET.get("dept", "")
    return JsonResponse({"rows": query_ledger(dept)})
`,
      },
      {
        path: 'ledger/repo.py',
        content: `from django.db import connection

def query_ledger(dept: str):
    with connection.cursor() as cursor:
        cursor.execute("SELECT id, amount FROM ledger_entries WHERE department = %s", [dept])
        return cursor.fetchall()
`,
      },
    ],
  },
  {
    id: 'PYHO2-27-SQLI-DJANGO-RAW-PARAM-CLEAN',
    title: 'Safe Django Model.objects.raw() with bind params',
    category: 'SQL Injection',
    subcategory: 'django-raw-param-clean',
    description: 'Warehouse.objects.raw passes user input through second params list argument.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO2-24-SQLI-DJANGO-RAW-PERCENT-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'inventory/views.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'Warehouse.objects.raw("SELECT * FROM inventory_warehouse WHERE city = %s", [city])',
    files: [
      {
        path: 'inventory/views.py',
        content: `from django.http import JsonResponse
from .models import Warehouse

def warehouses_by_city(request):
    city = request.GET.get("city", "")
    items = list(Warehouse.objects.raw("SELECT * FROM inventory_warehouse WHERE city = %s", [city]))
    return JsonResponse({"count": len(items)})
`,
      },
    ],
  },
  {
    id: 'PYHO2-28-SQLI-FLASK-SQLALCHEMY-PARAM-CLEAN',
    title: 'Safe Flask SQLAlchemy text() with bound named parameter',
    category: 'SQL Injection',
    subcategory: 'flask-sqlalchemy-param-clean',
    description: 'SQLAlchemy text() uses :owner placeholder with bound dict argument.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO2-25-SQLI-FLASK-SQLALCHEMY-AUGASSIGN-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'reports/dao.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'db.session.execute(text("SELECT id, title FROM reports WHERE owner = :owner"), {"owner": owner})',
    files: [
      {
        path: 'reports/routes.py',
        content: `from flask import Blueprint, request, jsonify
from .dao import fetch_reports

bp = Blueprint("reports", __name__)

@bp.get("/reports")
def list_reports():
    owner = request.args.get("owner", "")
    return jsonify({"reports": fetch_reports(owner)})
`,
      },
      {
        path: 'reports/dao.py',
        content: `from sqlalchemy import text
from .db import db

def fetch_reports(owner: str):
    return db.session.execute(
        text("SELECT id, title FROM reports WHERE owner = :owner"),
        {"owner": owner},
    ).fetchall()
`,
      },
    ],
  },

  // ============================================================================
  // E. MULTI-FILE TAINT & AUTHORIZATION CONTROLS (4 cases: 2 vuln, 2 clean)
  // ============================================================================
  {
    id: 'PYHO2-29-SSRF-FASTAPI-CROSSFILE-VULN',
    title: 'FastAPI cross-file SSRF via httpx.get on user-supplied webhook URL',
    category: 'Server-Side Request Forgery (SSRF)',
    subcategory: 'fastapi-httpx-ssrf-xfile',
    description: 'FastAPI route passes user webhook URL through notifier helper to httpx.get() without host allowlist.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO2-31-SSRF-FASTAPI-ALLOWLIST-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'hooks/notifier.py',
    expectedRuleIds: ['PY-SSRF'],
    expectedVulnFamilies: ['ssrf'],
    expectedCwe: 'CWE-918',
    expectedEvidence: 'httpx.get(target_url, timeout=5)',
    files: [
      {
        path: 'hooks/api.py',
        content: `from fastapi import FastAPI
from .notifier import ping_hook

app = FastAPI()

@app.post("/hooks/test")
def test_hook(webhook_url: str):
    return {"status": ping_hook(webhook_url)}
`,
      },
      {
        path: 'hooks/notifier.py',
        content: `import httpx

def ping_hook(target_url: str) -> int:
    resp = httpx.get(target_url, timeout=5)
    return resp.status_code
`,
      },
    ],
  },
  {
    id: 'PYHO2-30-CMDI-DJANGO-BRANCH-VULN',
    title: 'Django cross-file command injection via subprocess.run(shell=True)',
    category: 'Command Injection',
    subcategory: 'django-subprocess-shell-xfile',
    description: 'Django view routes hostname parameter into diagnostic helper invoking subprocess.run(shell=True).',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO2-32-CMDI-DJANGO-LIST-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'ops/netdiag.py',
    expectedRuleIds: ['PY-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedCwe: 'CWE-78',
    expectedEvidence: 'subprocess.run(f"dig {host}", shell=True, capture_output=True)',
    files: [
      {
        path: 'ops/views.py',
        content: `from django.http import JsonResponse
from .netdiag import lookup_dns

def dns_view(request):
    host = request.GET.get("host", "")
    return JsonResponse({"out": lookup_dns(host)})
`,
      },
      {
        path: 'ops/netdiag.py',
        content: `import subprocess

def lookup_dns(host: str) -> str:
    res = subprocess.run(f"dig {host}", shell=True, capture_output=True, text=True)
    return res.stdout
`,
      },
    ],
  },
  {
    id: 'PYHO2-31-SSRF-FASTAPI-ALLOWLIST-CLEAN',
    title: 'Safe FastAPI webhook ping with strict hostname allowlist',
    category: 'Server-Side Request Forgery (SSRF)',
    subcategory: 'fastapi-httpx-allowlist-clean',
    description: 'Notifier validates urlparse(target_url).hostname against ALLOWED_HOSTS before calling httpx.get.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO2-29-SSRF-FASTAPI-CROSSFILE-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'hooks/notifier.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'if parsed.hostname not in ALLOWED_HOSTS: raise ValueError("blocked")',
    files: [
      {
        path: 'hooks/api.py',
        content: `from fastapi import FastAPI
from .notifier import ping_hook

app = FastAPI()

@app.post("/hooks/test")
def test_hook(webhook_url: str):
    return {"status": ping_hook(webhook_url)}
`,
      },
      {
        path: 'hooks/notifier.py',
        content: `from urllib.parse import urlparse
import httpx

ALLOWED_HOSTS = {"hooks.trusted.example.com", "events.trusted.example.com"}

def ping_hook(target_url: str) -> int:
    parsed = urlparse(target_url)
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("Untrusted webhook host")
    resp = httpx.get(target_url, timeout=5)
    return resp.status_code
`,
      },
    ],
  },
  {
    id: 'PYHO2-32-CMDI-DJANGO-LIST-CLEAN',
    title: 'Safe Django diagnostic command using subprocess.run list with shell=False',
    category: 'Command Injection',
    subcategory: 'django-subprocess-list-clean',
    description: 'Diagnostic helper passes fixed executable and host argument list with shell=False.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO2-30-CMDI-DJANGO-BRANCH-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'ops/netdiag.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'subprocess.run(["dig", "--", host], shell=False, capture_output=True)',
    files: [
      {
        path: 'ops/views.py',
        content: `from django.http import JsonResponse
from .netdiag import lookup_dns

def dns_view(request):
    host = request.GET.get("host", "")
    return JsonResponse({"out": lookup_dns(host)})
`,
      },
      {
        path: 'ops/netdiag.py',
        content: `import subprocess

def lookup_dns(host: str) -> str:
    res = subprocess.run(["dig", "--", host], shell=False, capture_output=True, text=True)
    return res.stdout
`,
      },
    ],
  },
];
