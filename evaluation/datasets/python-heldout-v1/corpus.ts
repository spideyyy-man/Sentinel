/**
 * Phase 9 — Blind Held-Out Python Evaluation Corpus (`python-heldout-v1`).
 *
 * GOVERNANCE INVARIANT:
 *   - Authored independently as 24 multi-file realistic Python applications
 *     (12 vulnerable + 12 clean controls) across Flask, Django, FastAPI, and General Python.
 *   - Frozen with SHA-256 manifest BEFORE evaluation execution.
 *   - NEVER used to tune or modify Python engine rules during Phase 9!
 *   - Single blind evaluation run reported honestly (including any misses or false positives).
 */

import type { SyntheticFixtureCase } from '../../types';

export const PYTHON_HELDOUT_V1_CORPUS: SyntheticFixtureCase[] = [
  // ── 1. Vulnerable: Flask multi-file command injection via re-exported helper
  {
    id: 'PYHO-01-CMDI-FLASK-REEXPORT-VULN',
    title: 'Flask command injection across __init__.py package re-export into subprocess.Popen',
    category: 'Command Injection',
    subcategory: 'flask-reexport-popen',
    description: 'Flask blueprint imports converter through package __init__.py re-export; converter calls subprocess.Popen(shell=True).',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO-02-CMDI-FLASK-SAFE-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'media/converter.py',
    expectedRuleIds: ['PY-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedCwe: 'CWE-78',
    expectedEvidence: 'subprocess.Popen(f"ffmpeg -i {src} out.mp4", shell=True)',
    files: [
      {
        path: 'web/routes.py',
        content: `from flask import Blueprint, request, jsonify
from media import convert_clip

media_bp = Blueprint("media", __name__, url_prefix="/media")

@media_bp.post("/convert")
def convert():
    src = request.form.get("source", "")
    pid = convert_clip(src)
    return jsonify({"pid": pid})
`,
      },
      {
        path: 'media/__init__.py',
        content: `from .converter import convert_clip\n`,
      },
      {
        path: 'media/converter.py',
        content: `import subprocess

def convert_clip(src: str) -> int:
    proc = subprocess.Popen(f"ffmpeg -i {src} out.mp4", shell=True)
    return proc.pid
`,
      },
    ],
  },
  // ── 2. Clean: Flask multi-file command execution using shlex.quote / arg list
  {
    id: 'PYHO-02-CMDI-FLASK-SAFE-CLEAN',
    title: 'Flask multi-file safe subprocess.Popen with fixed executable list',
    category: 'Command Injection',
    subcategory: 'flask-reexport-safe-list',
    description: 'Media converter invokes subprocess.Popen with constant executable and argument array, shell=False.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO-01-CMDI-FLASK-REEXPORT-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'media/converter.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'subprocess.Popen(["ffmpeg", "-i", src, "out.mp4"], shell=False)',
    files: [
      {
        path: 'web/routes.py',
        content: `from flask import Blueprint, request, jsonify
from media import convert_clip

media_bp = Blueprint("media", __name__, url_prefix="/media")

@media_bp.post("/convert")
def convert():
    src = request.form.get("source", "")
    return jsonify({"pid": convert_clip(src)})
`,
      },
      {
        path: 'media/__init__.py',
        content: `from .converter import convert_clip\n`,
      },
      {
        path: 'media/converter.py',
        content: `import subprocess

def convert_clip(src: str) -> int:
    proc = subprocess.Popen(["ffmpeg", "-i", src, "out.mp4"], shell=False)
    return proc.pid
`,
      },
    ],
  },

  // ── 3. Vulnerable: Django cross-file SQL injection via cursor.execute(.format)
  {
    id: 'PYHO-03-SQLI-DJANGO-FORMAT-VULN',
    title: 'Django cross-file SQL injection via str.format() into cursor.execute',
    category: 'SQL Injection',
    subcategory: 'django-cursor-format',
    description: 'Django view routes query parameter into analytics repository executing .format()-built SQL.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO-04-SQLI-DJANGO-PARAM-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'analytics/queries.py',
    expectedRuleIds: ['PY-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedCwe: 'CWE-89',
    expectedEvidence: 'cursor.execute("SELECT count(*) FROM events WHERE region = \'{}\'".format(region))',
    files: [
      {
        path: 'analytics/urls.py',
        content: `from django.urls import path
from . import views

urlpatterns = [path("metrics/", views.region_metrics)]
`,
      },
      {
        path: 'analytics/views.py',
        content: `from django.http import JsonResponse
from .queries import count_events

def region_metrics(request):
    region = request.GET.get("region", "us")
    return JsonResponse({"total": count_events(region)})
`,
      },
      {
        path: 'analytics/queries.py',
        content: `from django.db import connection

def count_events(region: str) -> int:
    with connection.cursor() as cursor:
        sql = "SELECT count(*) FROM events WHERE region = '{}'".format(region)
        cursor.execute(sql)
        return cursor.fetchone()[0]
`,
      },
    ],
  },
  // ── 4. Clean: Django cross-file parameterized cursor.execute
  {
    id: 'PYHO-04-SQLI-DJANGO-PARAM-CLEAN',
    title: 'Django cross-file parameterized SQL cursor.execute',
    category: 'SQL Injection',
    subcategory: 'django-cursor-parameterized',
    description: 'Analytics query helper uses %s placeholder with bound parameter list.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO-03-SQLI-DJANGO-FORMAT-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'analytics/queries.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'cursor.execute("SELECT count(*) FROM events WHERE region = %s", [region])',
    files: [
      {
        path: 'analytics/urls.py',
        content: `from django.urls import path
from . import views

urlpatterns = [path("metrics/", views.region_metrics)]
`,
      },
      {
        path: 'analytics/views.py',
        content: `from django.http import JsonResponse
from .queries import count_events

def region_metrics(request):
    region = request.GET.get("region", "us")
    return JsonResponse({"total": count_events(region)})
`,
      },
      {
        path: 'analytics/queries.py',
        content: `from django.db import connection

def count_events(region: str) -> int:
    with connection.cursor() as cursor:
        cursor.execute("SELECT count(*) FROM events WHERE region = %s", [region])
        return cursor.fetchone()[0]
`,
      },
    ],
  },

  // ── 5. Vulnerable: FastAPI SSRF across service layer via urllib.request.urlopen
  {
    id: 'PYHO-05-SSRF-FASTAPI-URLLIB-VULN',
    title: 'FastAPI cross-file SSRF via urllib.request.urlopen',
    category: 'SSRF',
    subcategory: 'fastapi-urllib-cross-file',
    description: 'FastAPI feed endpoint forwards user-supplied feed_url to a service calling urllib.request.urlopen.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO-06-SSRF-FASTAPI-GUARD-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'services/feeds.py',
    expectedRuleIds: ['PY-SSRF'],
    expectedVulnFamilies: ['ssrf'],
    expectedCwe: 'CWE-918',
    expectedEvidence: 'urllib.request.urlopen(feed_url)',
    files: [
      {
        path: 'app/main.py',
        content: `from fastapi import FastAPI
from services.feeds import read_rss

app = FastAPI()

@app.get("/rss")
async def fetch_rss(feed_url: str):
    return {"bytes": len(read_rss(feed_url))}
`,
      },
      {
        path: 'services/feeds.py',
        content: `import urllib.request

def read_rss(feed_url: str) -> bytes:
    with urllib.request.urlopen(feed_url) as resp:
        return resp.read()
`,
      },
    ],
  },
  // ── 6. Clean: FastAPI SSRF prevented by host allowlist check
  {
    id: 'PYHO-06-SSRF-FASTAPI-GUARD-CLEAN',
    title: 'FastAPI outbound RSS fetch guarded by domain allowlist',
    category: 'SSRF',
    subcategory: 'fastapi-urllib-allowlist',
    description: 'Feed service checks urlparse(feed_url).hostname against TRUSTED_DOMAINS before calling urlopen.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO-05-SSRF-FASTAPI-URLLIB-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'services/feeds.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'if parsed.hostname not in TRUSTED_DOMAINS: raise ValueError()',
    files: [
      {
        path: 'app/main.py',
        content: `from fastapi import FastAPI
from services.feeds import read_rss

app = FastAPI()

@app.get("/rss")
async def fetch_rss(feed_url: str):
    return {"bytes": len(read_rss(feed_url))}
`,
      },
      {
        path: 'services/feeds.py',
        content: `from urllib.parse import urlparse
import urllib.request

TRUSTED_DOMAINS = {"feeds.example.com", "blog.example.org"}

def read_rss(feed_url: str) -> bytes:
    parsed = urlparse(feed_url)
    if parsed.hostname not in TRUSTED_DOMAINS:
        raise ValueError("Untrusted domain")
    with urllib.request.urlopen(feed_url) as resp:
        return resp.read()
`,
      },
    ],
  },

  // ── 7. Vulnerable: FastAPI path traversal via FileResponse across helper
  {
    id: 'PYHO-07-PATH-FASTAPI-FILERESPONSE-VULN',
    title: 'FastAPI cross-file path traversal via FileResponse',
    category: 'Path Traversal',
    subcategory: 'fastapi-fileresponse',
    description: 'FastAPI download router resolves path via helper without confinement and returns FileResponse.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO-08-PATH-FASTAPI-BASENAME-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'routers/assets.py',
    expectedRuleIds: ['PY-PATH-TRAVERSAL'],
    expectedVulnFamilies: ['path-traversal'],
    expectedCwe: 'CWE-22',
    expectedEvidence: 'return FileResponse(full)',
    files: [
      {
        path: 'helpers/paths.py',
        content: `import os

def build_asset_path(rel_name: str) -> str:
    return os.path.join("/data/assets", rel_name)
`,
      },
      {
        path: 'routers/assets.py',
        content: `from fastapi import APIRouter
from fastapi.responses import FileResponse
from helpers.paths import build_asset_path

router = APIRouter()

@router.get("/assets/{rel_name}")
async def download_asset(rel_name: str):
    full = build_asset_path(rel_name)
    return FileResponse(full)
`,
      },
    ],
  },
  // ── 8. Clean: FastAPI path download confined via os.path.basename
  {
    id: 'PYHO-08-PATH-FASTAPI-BASENAME-CLEAN',
    title: 'FastAPI FileResponse protected by os.path.basename in helper',
    category: 'Path Traversal',
    subcategory: 'fastapi-fileresponse-basename',
    description: 'Path helper strips directory traversal components via os.path.basename.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO-07-PATH-FASTAPI-FILERESPONSE-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'routers/assets.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'safe = os.path.basename(rel_name)',
    files: [
      {
        path: 'helpers/paths.py',
        content: `import os

def build_asset_path(rel_name: str) -> str:
    safe = os.path.basename(rel_name)
    return os.path.join("/data/assets", safe)
`,
      },
      {
        path: 'routers/assets.py',
        content: `from fastapi import APIRouter
from fastapi.responses import FileResponse
from helpers.paths import build_asset_path

router = APIRouter()

@router.get("/assets/{rel_name}")
async def download_asset(rel_name: str):
    full = build_asset_path(rel_name)
    return FileResponse(full)
`,
      },
    ],
  },

  // ── 9. Vulnerable: Flask cross-file SSTI via jinja2.Template
  {
    id: 'PYHO-09-SSTI-JINJA2-CROSSFILE-VULN',
    title: 'Flask cross-file SSTI via jinja2.Template(template_str)',
    category: 'SSTI',
    subcategory: 'flask-jinja2-template-crossfile',
    description: 'Flask email preview route passes user subject template to renderer module calling jinja2.Template.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO-10-SSTI-JINJA2-STATIC-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'mailer/renderer.py',
    expectedRuleIds: ['PY-SSTI'],
    expectedVulnFamilies: ['ssti'],
    expectedCwe: 'CWE-1336',
    expectedEvidence: 'Template(tpl_source).render(user="demo")',
    files: [
      {
        path: 'api/mail.py',
        content: `from flask import Blueprint, request
from mailer.renderer import render_preview

mail_bp = Blueprint("mail", __name__)

@mail_bp.post("/mail/preview")
def preview_mail():
    tpl = request.form.get("template", "")
    return render_preview(tpl)
`,
      },
      {
        path: 'mailer/renderer.py',
        content: `from jinja2 import Template

def render_preview(tpl_source: str) -> str:
    return Template(tpl_source).render(user="demo")
`,
      },
    ],
  },
  // ── 10. Clean: Flask static Jinja2 template with user context value
  {
    id: 'PYHO-10-SSTI-JINJA2-STATIC-CLEAN',
    title: 'Flask safe Jinja2 constant template with user input as context variable',
    category: 'SSTI',
    subcategory: 'flask-jinja2-context-safe',
    description: 'Renderer compiles a constant template string and passes untrusted input only as context variable.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO-09-SSTI-JINJA2-CROSSFILE-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'mailer/renderer.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'Template("Hello {{ subject }}").render(subject=subject)',
    files: [
      {
        path: 'api/mail.py',
        content: `from flask import Blueprint, request
from mailer.renderer import render_preview

mail_bp = Blueprint("mail", __name__)

@mail_bp.post("/mail/preview")
def preview_mail():
    subject = request.form.get("subject", "")
    return render_preview(subject)
`,
      },
      {
        path: 'mailer/renderer.py',
        content: `from jinja2 import Template

def render_preview(subject: str) -> str:
    return Template("Hello {{ subject }}").render(subject=subject)
`,
      },
    ],
  },

  // ── 11. Vulnerable: Django unsafe YAML deserialization across helper
  {
    id: 'PYHO-11-DESER-DJANGO-YAML-VULN',
    title: 'Django cross-file unsafe yaml.load deserialization',
    category: 'Unsafe Deserialization',
    subcategory: 'django-yaml-unsafe',
    description: 'Django import view passes request.body into parser helper using yaml.load without SafeLoader.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO-12-DESER-DJANGO-YAML-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'workflows/parser.py',
    expectedRuleIds: ['PY-UNSAFE-DESER'],
    expectedVulnFamilies: ['unsafe-deserialization'],
    expectedCwe: 'CWE-502',
    expectedEvidence: 'yaml.load(raw, Loader=yaml.UnsafeLoader)',
    files: [
      {
        path: 'workflows/urls.py',
        content: `from django.urls import path
from . import views
urlpatterns = [path("workflows/import/", views.import_workflow)]
`,
      },
      {
        path: 'workflows/views.py',
        content: `from django.http import JsonResponse
from .parser import load_definition

def import_workflow(request):
    defn = load_definition(request.body)
    return JsonResponse({"ok": bool(defn)})
`,
      },
      {
        path: 'workflows/parser.py',
        content: `import yaml

def load_definition(raw):
    return yaml.load(raw, Loader=yaml.UnsafeLoader)
`,
      },
    ],
  },
  // ── 12. Clean: Django safe yaml.load with SafeLoader
  {
    id: 'PYHO-12-DESER-DJANGO-YAML-CLEAN',
    title: 'Django cross-file safe yaml.load with SafeLoader',
    category: 'Unsafe Deserialization',
    subcategory: 'django-yaml-safeloader',
    description: 'Parser helper explicitly passes Loader=yaml.SafeLoader.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO-11-DESER-DJANGO-YAML-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'workflows/parser.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'yaml.load(raw, Loader=yaml.SafeLoader)',
    files: [
      {
        path: 'workflows/urls.py',
        content: `from django.urls import path
from . import views
urlpatterns = [path("workflows/import/", views.import_workflow)]
`,
      },
      {
        path: 'workflows/views.py',
        content: `from django.http import JsonResponse
from .parser import load_definition

def import_workflow(request):
    defn = load_definition(request.body)
    return JsonResponse({"ok": bool(defn)})
`,
      },
      {
        path: 'workflows/parser.py',
        content: `import yaml

def load_definition(raw):
    return yaml.load(raw, Loader=yaml.SafeLoader)
`,
      },
    ],
  },

  // ── 13. Vulnerable: FastAPI cross-file dynamic exec()
  {
    id: 'PYHO-13-EXEC-FASTAPI-VULN',
    title: 'FastAPI cross-file dynamic code execution via exec()',
    category: 'Dynamic Code Execution',
    subcategory: 'fastapi-exec-crossfile',
    description: 'FastAPI rule engine endpoint executes user-supplied script via exec() in evaluator module.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO-14-EXEC-CONST-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'rules/runner.py',
    expectedRuleIds: ['PY-CODE-EXEC'],
    expectedVulnFamilies: ['code-execution'],
    expectedCwe: 'CWE-94',
    expectedEvidence: 'exec(script, {})',
    files: [
      {
        path: 'main.py',
        content: `from fastapi import FastAPI
from rules.runner import run_rule

app = FastAPI()

@app.post("/rules/test")
async def test_rule(script: str):
    run_rule(script)
    return {"ran": True}
`,
      },
      {
        path: 'rules/runner.py',
        content: `def run_rule(script: str):
    exec(script, {})
`,
      },
    ],
  },
  // ── 14. Clean: Constant-only lookup dispatch (no exec/eval on user input)
  {
    id: 'PYHO-14-EXEC-CONST-CLEAN',
    title: 'FastAPI safe allowlisted rule dispatch without dynamic exec',
    category: 'Dynamic Code Execution',
    subcategory: 'fastapi-safe-dispatch',
    description: 'Rule engine maps user rule name via constant dictionary without eval/exec.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO-13-EXEC-FASTAPI-VULN',
    complexity: 'false_positive_control',
    expectedFile: 'rules/runner.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'RULES.get(rule_name)',
    files: [
      {
        path: 'main.py',
        content: `from fastapi import FastAPI
from rules.runner import run_rule

app = FastAPI()

@app.post("/rules/test")
async def test_rule(rule_name: str):
    return {"result": run_rule(rule_name)}
`,
      },
      {
        path: 'rules/runner.py',
        content: `RULES = {"double": lambda x: x * 2, "zero": lambda x: 0}

def run_rule(rule_name: str):
    fn = RULES.get(rule_name)
    return fn(10) if fn else None
`,
      },
    ],
  },

  // ── 15. Vulnerable: Flask open redirect via cross-file helper
  {
    id: 'PYHO-15-REDIRECT-FLASK-CROSSFILE-VULN',
    title: 'Flask cross-file open redirect from query return_to parameter',
    category: 'Open Redirect',
    subcategory: 'flask-redirect-crossfile',
    description: 'Flask auth callback passes query return_to through helper directly into flask.redirect.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO-16-REDIRECT-FLASK-SAFE-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'auth/nav.py',
    expectedRuleIds: ['PY-OPEN-REDIRECT'],
    expectedVulnFamilies: ['open-redirect'],
    expectedCwe: 'CWE-601',
    expectedEvidence: 'return redirect(target)',
    files: [
      {
        path: 'auth/routes.py',
        content: `from flask import Blueprint, request
from auth.nav import complete_login

auth_bp = Blueprint("auth", __name__)

@auth_bp.get("/callback")
def callback():
    dest = request.args.get("return_to", "/")
    return complete_login(dest)
`,
      },
      {
        path: 'auth/nav.py',
        content: `from flask import redirect

def complete_login(target: str):
    return redirect(target)
`,
      },
    ],
  },
  // ── 16. Clean: Flask redirect guarded by allowlist set
  {
    id: 'PYHO-16-REDIRECT-FLASK-SAFE-CLEAN',
    title: 'Flask redirect restricted to allowlisted relative destinations',
    category: 'Open Redirect',
    subcategory: 'flask-redirect-allowlist',
    description: 'Navigation helper validates target against ALLOWED_DESTINATIONS before redirecting.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO-15-REDIRECT-FLASK-CROSSFILE-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'auth/nav.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'if target not in ALLOWED_DESTINATIONS: return redirect("/")',
    files: [
      {
        path: 'auth/routes.py',
        content: `from flask import Blueprint, request
from auth.nav import complete_login

auth_bp = Blueprint("auth", __name__)

@auth_bp.get("/callback")
def callback():
    dest = request.args.get("return_to", "/")
    return complete_login(dest)
`,
      },
      {
        path: 'auth/nav.py',
        content: `from flask import redirect

ALLOWED_DESTINATIONS = {"/dashboard", "/settings", "/billing"}

def complete_login(target: str):
    if target not in ALLOWED_DESTINATIONS:
        return redirect("/")
    return redirect(target)
`,
      },
    ],
  },

  // ── 17. Vulnerable: FastAPI NoSQL $where injection in PyMongo
  {
    id: 'PYHO-17-NOSQLI-FASTAPI-WHERE-VULN',
    title: 'FastAPI PyMongo NoSQL injection via $where expression',
    category: 'NoSQL Injection',
    subcategory: 'fastapi-pymongo-where',
    description: 'FastAPI search endpoint injects untrusted expression into MongoDB $where filter.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO-18-NOSQLI-FASTAPI-SAFE-CLEAN',
    complexity: 'direct',
    expectedFile: 'mongo_api.py',
    expectedRuleIds: ['PY-NOSQL-INJECTION'],
    expectedVulnFamilies: ['nosql-injection'],
    expectedCwe: 'CWE-943',
    expectedEvidence: 'orders_col.find({"$where": f"this.code == \'{code}\'"})',
    files: [
      {
        path: 'mongo_api.py',
        content: `from fastapi import FastAPI
from pymongo import MongoClient

app = FastAPI()
orders_col = MongoClient().shop.orders

@app.get("/orders/search")
async def search_orders(code: str):
    docs = list(orders_col.find({"$where": f"this.code == '{code}'"}))
    return {"count": len(docs)}
`,
      },
    ],
  },
  // ── 18. Clean: FastAPI PyMongo coerced scalar equality filter
  {
    id: 'PYHO-18-NOSQLI-FASTAPI-SAFE-CLEAN',
    title: 'FastAPI PyMongo safe scalar equality query',
    category: 'NoSQL Injection',
    subcategory: 'fastapi-pymongo-safe',
    description: 'FastAPI search coerces code with str() and passes a standard equality filter.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO-17-NOSQLI-FASTAPI-WHERE-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'mongo_api.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'orders_col.find({"code": str(code)})',
    files: [
      {
        path: 'mongo_api.py',
        content: `from fastapi import FastAPI
from pymongo import MongoClient

app = FastAPI()
orders_col = MongoClient().shop.orders

@app.get("/orders/search")
async def search_orders(code: str):
    docs = list(orders_col.find({"code": str(code)}))
    return {"count": len(docs)}
`,
      },
    ],
  },

  // ── 19. Vulnerable: Django cross-file IDOR on private billing statement
  {
    id: 'PYHO-19-IDOR-DJANGO-BILLING-VULN',
    title: 'Django cross-file IDOR on authenticated billing statement view',
    category: 'IDOR / BOLA',
    subcategory: 'django-crossfile-idor',
    description: 'Authenticated Django view delegates to billing service loading Statement by ID without tenant/owner check.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO-20-IDOR-DJANGO-TENANT-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'billing/views.py',
    expectedRuleIds: ['PY-IDOR-BOLA'],
    expectedVulnFamilies: ['idor-bola'],
    expectedCwe: 'CWE-639',
    expectedEvidence: 'Statement.objects.get(pk=statement_id)',
    files: [
      {
        path: 'billing/urls.py',
        content: `from django.urls import path
from . import views
urlpatterns = [path("statements/<int:statement_id>/", views.view_statement)]
`,
      },
      {
        path: 'billing/views.py',
        content: `from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from .services import fetch_statement

@login_required
def view_statement(request, statement_id):
    st = fetch_statement(statement_id)
    return JsonResponse({"id": st.id, "balance": st.balance})
`,
      },
      {
        path: 'billing/services.py',
        content: `from .models import Statement

def fetch_statement(statement_id):
    return Statement.objects.get(pk=statement_id)
`,
      },
    ],
  },
  // ── 20. Clean: Django cross-file billing statement scoped by tenant_id
  {
    id: 'PYHO-20-IDOR-DJANGO-TENANT-CLEAN',
    title: 'Django cross-file billing statement properly scoped by tenant_id',
    category: 'IDOR / BOLA',
    subcategory: 'django-tenant-scoped',
    description: 'Billing service enforces tenant_id=user.tenant_id in ORM query.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO-19-IDOR-DJANGO-BILLING-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'billing/views.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'Statement.objects.get(pk=statement_id, tenant_id=tenant_id)',
    files: [
      {
        path: 'billing/urls.py',
        content: `from django.urls import path
from . import views
urlpatterns = [path("statements/<int:statement_id>/", views.view_statement)]
`,
      },
      {
        path: 'billing/views.py',
        content: `from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from .services import fetch_statement

@login_required
def view_statement(request, statement_id):
    st = fetch_statement(statement_id, request.user.tenant_id)
    return JsonResponse({"id": st.id, "balance": st.balance})
`,
      },
      {
        path: 'billing/services.py',
        content: `from .models import Statement

def fetch_statement(statement_id, tenant_id):
    return Statement.objects.get(pk=statement_id, tenant_id=tenant_id)
`,
      },
    ],
  },

  // ── 21. Vulnerable: FastAPI cross-file IDOR on private ticket deletion
  {
    id: 'PYHO-21-IDOR-FASTAPI-DELETE-VULN',
    title: 'FastAPI cross-file IDOR on authenticated ticket deletion',
    category: 'IDOR / BOLA',
    subcategory: 'fastapi-delete-idor',
    description: 'FastAPI DELETE endpoint authenticates caller via Depends(get_current_user) but deletes ticket without checking owner.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO-22-IDOR-FASTAPI-OWNER-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'api/tickets.py',
    expectedRuleIds: ['PY-IDOR-BOLA'],
    expectedVulnFamilies: ['idor-bola'],
    expectedCwe: 'CWE-639',
    expectedEvidence: 'tickets_col.delete_one({"_id": ticket_id})',
    files: [
      {
        path: 'api/deps.py',
        content: `def get_current_user():
    return {"id": "u-1", "role": "user"}
`,
      },
      {
        path: 'repos/tickets.py',
        content: `def remove_ticket(tickets_col, ticket_id: str):
    return tickets_col.delete_one({"_id": ticket_id})
`,
      },
      {
        path: 'api/tickets.py',
        content: `from fastapi import APIRouter, Depends
from api.deps import get_current_user
from repos.tickets import remove_ticket

router = APIRouter(prefix="/v1")

@router.delete("/tickets/{ticket_id}")
async def delete_ticket(ticket_id: str, user=Depends(get_current_user), tickets_col=None):
    remove_ticket(tickets_col, ticket_id)
    return {"deleted": ticket_id}
`,
      },
    ],
  },
  // ── 22. Clean: FastAPI ticket deletion scoped by owner_id
  {
    id: 'PYHO-22-IDOR-FASTAPI-OWNER-CLEAN',
    title: 'FastAPI ticket deletion safely scoped by owner_id',
    category: 'IDOR / BOLA',
    subcategory: 'fastapi-delete-owner-scoped',
    description: 'Repository scopes MongoDB delete_one with owner_id=user.id.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO-21-IDOR-FASTAPI-DELETE-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'api/tickets.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'tickets_col.delete_one({"_id": ticket_id, "owner_id": owner_id})',
    files: [
      {
        path: 'api/deps.py',
        content: `def get_current_user():
    return {"id": "u-1", "role": "user"}
`,
      },
      {
        path: 'repos/tickets.py',
        content: `def remove_ticket(tickets_col, ticket_id: str, owner_id: str):
    return tickets_col.delete_one({"_id": ticket_id, "owner_id": owner_id})
`,
      },
      {
        path: 'api/tickets.py',
        content: `from fastapi import APIRouter, Depends
from api.deps import get_current_user
from repos.tickets import remove_ticket

router = APIRouter(prefix="/v1")

@router.delete("/tickets/{ticket_id}")
async def delete_ticket(ticket_id: str, user=Depends(get_current_user), tickets_col=None):
    remove_ticket(tickets_col, ticket_id, user["id"])
    return {"deleted": ticket_id}
`,
      },
    ],
  },

  // ── 23. Vulnerable: Flask XSS via markupsafe.Markup on unsanitized input
  {
    id: 'PYHO-23-XSS-FLASK-MARKUP-VULN',
    title: 'Flask XSS via markupsafe.Markup on unescaped user comment',
    category: 'XSS',
    subcategory: 'flask-markup-xss',
    description: 'Flask comment route wraps untrusted form body in Markup() without escaping.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PYHO-24-XSS-FLASK-ESCAPE-CLEAN',
    complexity: 'direct',
    expectedFile: 'comments.py',
    expectedRuleIds: ['PY-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: 'Markup(f"<div class=comment>{body}</div>")',
    files: [
      {
        path: 'comments.py',
        content: `from flask import Flask, request
from markupsafe import Markup

app = Flask(__name__)

@app.post("/comment")
def post_comment():
    body = request.form.get("body", "")
    return Markup(f"<div class='comment'>{body}</div>")
`,
      },
    ],
  },
  // ── 24. Clean: Flask comment escaped via markupsafe.escape
  {
    id: 'PYHO-24-XSS-FLASK-ESCAPE-CLEAN',
    title: 'Flask comment safely escaped via markupsafe.escape',
    category: 'XSS',
    subcategory: 'flask-escape-safe',
    description: 'Flask comment route escapes user input via markupsafe.escape before returning HTML.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PYHO-23-XSS-FLASK-MARKUP-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'comments.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'safe = escape(body)',
    files: [
      {
        path: 'comments.py',
        content: `from flask import Flask, request
from markupsafe import escape

app = Flask(__name__)

@app.post("/comment")
def post_comment():
    body = request.form.get("body", "")
    safe = escape(body)
    return f"<div class='comment'>{safe}</div>"
`,
      },
    ],
  },
];
