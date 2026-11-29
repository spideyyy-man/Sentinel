/**
 * Phase 9 — Python Synthetic Security Evaluation Corpus (`python-synthetic-v1`).
 *
 * 48 realistic Python applications (24 vulnerable + 24 clean controls) spanning:
 *   - Flask, Django (including DRF), FastAPI, and General Python
 *   - Multi-file cross-file taint & authorization propagation
 *   - All 13 Phase 9 vulnerability categories (A–L + IDOR/BOLA)
 *   - Sanitizer & guard false-positive controls
 */

import type { SyntheticFixtureCase } from '../../types';

export const PYTHON_SYNTHETIC_V1_CORPUS: SyntheticFixtureCase[] = [
  // ── A. Command Injection (Flask, Django, FastAPI, Cross-File, Branch) ────
  {
    id: 'PY-SYN-01-CMDI-FLASK-VULN',
    title: 'Flask cross-file command injection via subprocess shell=True',
    category: 'Command Injection',
    subcategory: 'flask-cross-file-shell',
    description: 'Flask route passes request.args host parameter to a helper module calling subprocess.run(..., shell=True).',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PY-SYN-02-CMDI-FLASK-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'services/net_tools.py',
    expectedRuleIds: ['PY-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedCwe: 'CWE-78',
    expectedEvidence: 'subprocess.run(f"ping -c 1 {target}", shell=True)',
    files: [
      {
        path: 'app.py',
        content: `from flask import Flask, request, jsonify
from services.net_tools import ping_host

app = Flask(__name__)

@app.route("/api/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    output = ping_host(host)
    return jsonify({"output": output})
`,
      },
      {
        path: 'services/__init__.py',
        content: `from .net_tools import ping_host\n`,
      },
      {
        path: 'services/net_tools.py',
        content: `import subprocess

def ping_host(target: str) -> str:
    cmd = f"ping -c 1 {target}"
    res = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return res.stdout
`,
      },
    ],
  },
  {
    id: 'PY-SYN-02-CMDI-FLASK-CLEAN',
    title: 'Flask command execution safe fixed binary list with shell=False',
    category: 'Command Injection',
    subcategory: 'flask-safe-arg-list',
    description: 'Flask route passes input as argument element to fixed executable with shell=False.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PY-SYN-01-CMDI-FLASK-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'services/net_tools.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'subprocess.run(["ping", "-c", "1", target], shell=False)',
    files: [
      {
        path: 'app.py',
        content: `from flask import Flask, request, jsonify
from services.net_tools import ping_host

app = Flask(__name__)

@app.route("/api/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    return jsonify({"output": ping_host(host)})
`,
      },
      {
        path: 'services/net_tools.py',
        content: `import subprocess

def ping_host(target: str) -> str:
    res = subprocess.run(["ping", "-c", "1", target], shell=False, capture_output=True, text=True)
    return res.stdout
`,
      },
    ],
  },
  {
    id: 'PY-SYN-03-CMDI-BRANCH-VULN',
    title: 'FastAPI branch-dependent os.system command injection',
    category: 'Command Injection',
    subcategory: 'fastapi-branch-cmdi',
    description: 'FastAPI endpoint constructs command inside a conditional branch and executes via os.system.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PY-SYN-04-CMDI-ALLOWLIST-CLEAN',
    complexity: 'reassignment',
    expectedFile: 'main.py',
    expectedRuleIds: ['PY-CMD-INJECTION'],
    expectedVulnFamilies: ['command-injection'],
    expectedCwe: 'CWE-78',
    expectedEvidence: 'os.system(cmd)',
    files: [
      {
        path: 'main.py',
        content: `import os
from fastapi import FastAPI

app = FastAPI()

@app.get("/diagnostics")
async def diagnostics(mode: str, target: str):
    if mode == "trace":
        cmd = f"traceroute {target}"
    else:
        cmd = "uptime"
    os.system(cmd)
    return {"ok": True}
`,
      },
    ],
  },
  {
    id: 'PY-SYN-04-CMDI-ALLOWLIST-CLEAN',
    title: 'FastAPI command execution guarded by strict allowlist early return',
    category: 'Command Injection',
    subcategory: 'fastapi-allowlist-guard',
    description: 'FastAPI endpoint validates action against a strict constant set before running subprocess.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PY-SYN-03-CMDI-BRANCH-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'main.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'if action not in ALLOWED_ACTIONS: raise HTTPException(400)',
    files: [
      {
        path: 'main.py',
        content: `import subprocess
from fastapi import FastAPI, HTTPException

app = FastAPI()
ALLOWED_ACTIONS = {"status", "version"}

@app.get("/service")
async def run_service(action: str):
    if action not in ALLOWED_ACTIONS:
        raise HTTPException(status_code=400, detail="Invalid action")
    subprocess.run(f"myservice {action}", shell=True)
    return {"ok": True}
`,
      },
    ],
  },

  // ── B. SQL Injection (Flask, Django, FastAPI, SQLAlchemy) ───────────────
  {
    id: 'PY-SYN-05-SQLI-FLASK-VULN',
    title: 'Flask cross-file SQL injection via f-string in cursor.execute',
    category: 'SQL Injection',
    subcategory: 'flask-sqlite-fstring',
    description: 'Flask query param flows across a repository module into cursor.execute with f-string SQL interpolation.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PY-SYN-06-SQLI-FLASK-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'repos/user_repo.py',
    expectedRuleIds: ['PY-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedCwe: 'CWE-89',
    expectedEvidence: 'cursor.execute(f"SELECT id, email FROM users WHERE username = \'{username}\'")',
    files: [
      {
        path: 'routes/users.py',
        content: `from flask import Blueprint, request, jsonify
from repos.user_repo import find_user_by_name

users_bp = Blueprint("users", __name__)

@users_bp.get("/users/search")
def search():
    q = request.args.get("username", "")
    return jsonify(find_user_by_name(q))
`,
      },
      {
        path: 'repos/user_repo.py',
        content: `import sqlite3

def find_user_by_name(username: str):
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    query = f"SELECT id, email FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchall()
`,
      },
    ],
  },
  {
    id: 'PY-SYN-06-SQLI-FLASK-CLEAN',
    title: 'Flask parameterized SQL query via sqlite3 placeholders',
    category: 'SQL Injection',
    subcategory: 'flask-sqlite-parameterized',
    description: 'Flask query param passed safely as bound parameter tuple to cursor.execute.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PY-SYN-05-SQLI-FLASK-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'repos/user_repo.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'cursor.execute("SELECT id, email FROM users WHERE username = ?", (username,))',
    files: [
      {
        path: 'routes/users.py',
        content: `from flask import Blueprint, request, jsonify
from repos.user_repo import find_user_by_name

users_bp = Blueprint("users", __name__)

@users_bp.get("/users/search")
def search():
    q = request.args.get("username", "")
    return jsonify(find_user_by_name(q))
`,
      },
      {
        path: 'repos/user_repo.py',
        content: `import sqlite3

def find_user_by_name(username: str):
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    cursor.execute("SELECT id, email FROM users WHERE username = ?", (username,))
    return cursor.fetchall()
`,
      },
    ],
  },
  {
    id: 'PY-SYN-07-SQLI-DJANGO-RAW-VULN',
    title: 'Django Model.objects.raw SQL injection from request.GET',
    category: 'SQL Injection',
    subcategory: 'django-orm-raw',
    description: 'Django view interpolates request.GET parameter into Model.objects.raw query string.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PY-SYN-08-SQLI-DJANGO-ORM-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'shop/views.py',
    expectedRuleIds: ['PY-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedCwe: 'CWE-89',
    expectedEvidence: 'Product.objects.raw("SELECT * FROM shop_product WHERE sku = \'%s\'" % sku)',
    files: [
      {
        path: 'shop/urls.py',
        content: `from django.urls import path
from . import views

urlpatterns = [
    path("products/lookup/", views.lookup_product),
]
`,
      },
      {
        path: 'shop/views.py',
        content: `from django.http import JsonResponse
from .models import Product

def lookup_product(request):
    sku = request.GET.get("sku", "")
    rows = Product.objects.raw("SELECT * FROM shop_product WHERE sku = '%s'" % sku)
    return JsonResponse({"count": len(list(rows))})
`,
      },
    ],
  },
  {
    id: 'PY-SYN-08-SQLI-DJANGO-ORM-CLEAN',
    title: 'Django ORM safe parameterized filter query',
    category: 'SQL Injection',
    subcategory: 'django-orm-filter',
    description: 'Django view queries Product.objects.filter(sku=sku) safely via ORM.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PY-SYN-07-SQLI-DJANGO-RAW-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'shop/views.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'Product.objects.filter(sku=sku)',
    files: [
      {
        path: 'shop/urls.py',
        content: `from django.urls import path
from . import views

urlpatterns = [
    path("products/lookup/", views.lookup_product),
]
`,
      },
      {
        path: 'shop/views.py',
        content: `from django.http import JsonResponse
from .models import Product

def lookup_product(request):
    sku = request.GET.get("sku", "")
    rows = Product.objects.filter(sku=sku)
    return JsonResponse({"count": rows.count()})
`,
      },
    ],
  },
  {
    id: 'PY-SYN-09-SQLI-SQLALCHEMY-VULN',
    title: 'FastAPI SQLAlchemy text() SQL injection via string concatenation',
    category: 'SQL Injection',
    subcategory: 'fastapi-sqlalchemy-text',
    description: 'FastAPI route concatenates query param into sqlalchemy.text() executed against db session.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PY-SYN-10-SQLI-SQLALCHEMY-CLEAN',
    complexity: 'direct',
    expectedFile: 'api.py',
    expectedRuleIds: ['PY-SQL-INJECTION'],
    expectedVulnFamilies: ['sql-injection'],
    expectedCwe: 'CWE-89',
    expectedEvidence: 'text("SELECT * FROM items WHERE tag = \'" + tag + "\'")',
    files: [
      {
        path: 'api.py',
        content: `from fastapi import FastAPI
from sqlalchemy import text

app = FastAPI()

@app.get("/items")
def list_items(tag: str, db=None):
    stmt = text("SELECT * FROM items WHERE tag = '" + tag + "'")
    return db.execute(stmt).fetchall()
`,
      },
    ],
  },
  {
    id: 'PY-SYN-10-SQLI-SQLALCHEMY-CLEAN',
    title: 'FastAPI SQLAlchemy parameterized text() with bound params',
    category: 'SQL Injection',
    subcategory: 'fastapi-sqlalchemy-bindparams',
    description: 'FastAPI route uses constant SQL text with :tag parameter binding.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PY-SYN-09-SQLI-SQLALCHEMY-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'api.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'db.execute(text("SELECT * FROM items WHERE tag = :tag"), {"tag": tag})',
    files: [
      {
        path: 'api.py',
        content: `from fastapi import FastAPI
from sqlalchemy import text

app = FastAPI()

@app.get("/items")
def list_items(tag: str, db=None):
    return db.execute(text("SELECT * FROM items WHERE tag = :tag"), {"tag": tag}).fetchall()
`,
      },
    ],
  },

  // ── C. NoSQL Injection (PyMongo) ────────────────────────────────────────
  {
    id: 'PY-SYN-11-NOSQLI-PYMONGO-VULN',
    title: 'Flask PyMongo NoSQL operator injection from request.get_json()',
    category: 'NoSQL Injection',
    subcategory: 'flask-pymongo-raw-dict',
    description: 'Flask login route passes unvalidated JSON payload directly into PyMongo find_one.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PY-SYN-12-NOSQLI-PYMONGO-CLEAN',
    complexity: 'direct',
    expectedFile: 'auth_mongo.py',
    expectedRuleIds: ['PY-NOSQL-INJECTION'],
    expectedVulnFamilies: ['nosql-injection'],
    expectedCwe: 'CWE-943',
    expectedEvidence: 'users_col.find_one(payload)',
    files: [
      {
        path: 'auth_mongo.py',
        content: `from flask import Flask, request, jsonify
from pymongo import MongoClient

app = Flask(__name__)
users_col = MongoClient().mydb.users

@app.post("/login")
def login():
    payload = request.get_json()
    user = users_col.find_one(payload)
    return jsonify({"authenticated": bool(user)})
`,
      },
    ],
  },
  {
    id: 'PY-SYN-12-NOSQLI-PYMONGO-CLEAN',
    title: 'Flask PyMongo safe query with explicit str() scalar coercion',
    category: 'NoSQL Injection',
    subcategory: 'flask-pymongo-coerced',
    description: 'Flask login coerces username and token to explicit strings before querying MongoDB.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PY-SYN-11-NOSQLI-PYMONGO-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'auth_mongo.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'users_col.find_one({"username": str(data.get("username", ""))})',
    files: [
      {
        path: 'auth_mongo.py',
        content: `from flask import Flask, request, jsonify
from pymongo import MongoClient

app = Flask(__name__)
users_col = MongoClient().mydb.users

@app.post("/login")
def login():
    data = request.get_json() or {}
    username = str(data.get("username", ""))
    user = users_col.find_one({"username": username})
    return jsonify({"authenticated": bool(user)})
`,
      },
    ],
  },

  // ── D. SSRF (requests, httpx, urllib) ───────────────────────────────────
  {
    id: 'PY-SYN-13-SSRF-REQUESTS-VULN',
    title: 'FastAPI cross-file SSRF via requests.get on untrusted webhook URL',
    category: 'SSRF',
    subcategory: 'fastapi-requests-cross-file',
    description: 'FastAPI route passes user-supplied URL to a helper module calling requests.get without host allowlisting.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PY-SYN-14-SSRF-ALLOWLIST-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'clients/fetcher.py',
    expectedRuleIds: ['PY-SSRF'],
    expectedVulnFamilies: ['ssrf'],
    expectedCwe: 'CWE-918',
    expectedEvidence: 'requests.get(target_url, timeout=5)',
    files: [
      {
        path: 'routes.py',
        content: `from fastapi import FastAPI
from clients.fetcher import fetch_preview

app = FastAPI()

@app.post("/preview")
async def preview(url: str):
    body = fetch_preview(url)
    return {"length": len(body)}
`,
      },
      {
        path: 'clients/fetcher.py',
        content: `import requests

def fetch_preview(target_url: str) -> str:
    resp = requests.get(target_url, timeout=5)
    return resp.text
`,
      },
    ],
  },
  {
    id: 'PY-SYN-14-SSRF-ALLOWLIST-CLEAN',
    title: 'FastAPI outbound request guarded by strict hostname allowlist',
    category: 'SSRF',
    subcategory: 'fastapi-ssrf-allowlist',
    description: 'FastAPI endpoint validates urlparse(url).hostname against ALLOWED_HOSTS before calling requests.get.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PY-SYN-13-SSRF-REQUESTS-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'routes.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'if parsed.hostname not in ALLOWED_HOSTS: raise HTTPException(400)',
    files: [
      {
        path: 'routes.py',
        content: `from urllib.parse import urlparse
import requests
from fastapi import FastAPI, HTTPException

app = FastAPI()
ALLOWED_HOSTS = {"api.github.com", "status.example.com"}

@app.post("/preview")
async def preview(url: str):
    parsed = urlparse(url)
    if parsed.hostname not in ALLOWED_HOSTS:
        raise HTTPException(status_code=400, detail="Host not allowed")
    resp = requests.get(url, timeout=5)
    return {"length": len(resp.text)}
`,
      },
    ],
  },
  {
    id: 'PY-SYN-15-SSRF-HTTPX-VULN',
    title: 'Flask SSRF via httpx.get with untrusted callback URL',
    category: 'SSRF',
    subcategory: 'flask-httpx',
    description: 'Flask endpoint passes request.form URL directly to httpx.get.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PY-SYN-16-SSRF-FIXED-HOST-CLEAN',
    complexity: 'direct',
    expectedFile: 'webhook.py',
    expectedRuleIds: ['PY-SSRF'],
    expectedVulnFamilies: ['ssrf'],
    expectedCwe: 'CWE-918',
    expectedEvidence: 'httpx.get(callback_url)',
    files: [
      {
        path: 'webhook.py',
        content: `import httpx
from flask import Flask, request

app = Flask(__name__)

@app.post("/notify")
def notify():
    callback_url = request.form["callback_url"]
    r = httpx.get(callback_url)
    return {"status": r.status_code}
`,
      },
    ],
  },
  {
    id: 'PY-SYN-16-SSRF-FIXED-HOST-CLEAN',
    title: 'Flask outbound HTTP client to fixed internal host with int ID',
    category: 'SSRF',
    subcategory: 'flask-fixed-host',
    description: 'Flask route constructs URL against fixed trusted host using integer item ID.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PY-SYN-15-SSRF-HTTPX-VULN',
    complexity: 'false_positive_control',
    expectedFile: 'webhook.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'httpx.get(f"https://api.example.com/v1/orders/{item_id}")',
    files: [
      {
        path: 'webhook.py',
        content: `import httpx
from flask import Flask, request

app = Flask(__name__)

@app.get("/order-info")
def order_info():
    item_id = int(request.args.get("id", "0"))
    r = httpx.get(f"https://api.example.com/v1/orders/{item_id}")
    return {"status": r.status_code}
`,
      },
    ],
  },

  // ── E. Path Traversal ───────────────────────────────────────────────────
  {
    id: 'PY-SYN-17-PATH-FLASK-OPEN-VULN',
    title: 'Flask cross-file path traversal via open() without directory confinement',
    category: 'Path Traversal',
    subcategory: 'flask-open-cross-file',
    description: 'Flask route passes query filename into storage helper calling open(os.path.join(BASE, name)).',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PY-SYN-18-PATH-CONFINED-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'storage/reader.py',
    expectedRuleIds: ['PY-PATH-TRAVERSAL'],
    expectedVulnFamilies: ['path-traversal'],
    expectedCwe: 'CWE-22',
    expectedEvidence: 'with open(full_path, "r") as f:',
    files: [
      {
        path: 'app.py',
        content: `from flask import Flask, request
from storage.reader import read_report

app = Flask(__name__)

@app.get("/report")
def get_report():
    name = request.args.get("file", "")
    return read_report(name)
`,
      },
      {
        path: 'storage/reader.py',
        content: `import os

BASE_DIR = "/var/app/reports"

def read_report(filename: str) -> str:
    full_path = os.path.join(BASE_DIR, filename)
    with open(full_path, "r") as f:
        return f.read()
`,
      },
    ],
  },
  {
    id: 'PY-SYN-18-PATH-CONFINED-CLEAN',
    title: 'Flask path read safely confined with Path.resolve() and is_relative_to()',
    category: 'Path Traversal',
    subcategory: 'flask-path-resolve-confined',
    description: 'Storage helper canonicalizes path and verifies is_relative_to(BASE_DIR) before opening.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PY-SYN-17-PATH-FLASK-OPEN-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'storage/reader.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'if not target.is_relative_to(BASE_DIR): raise PermissionError()',
    files: [
      {
        path: 'app.py',
        content: `from flask import Flask, request
from storage.reader import read_report

app = Flask(__name__)

@app.get("/report")
def get_report():
    name = request.args.get("file", "")
    return read_report(name)
`,
      },
      {
        path: 'storage/reader.py',
        content: `from pathlib import Path

BASE_DIR = Path("/var/app/reports").resolve()

def read_report(filename: str) -> str:
    target = (BASE_DIR / filename).resolve()
    if not target.is_relative_to(BASE_DIR):
        raise PermissionError("Traversal blocked")
    return target.read_text()
`,
      },
    ],
  },
  {
    id: 'PY-SYN-19-PATH-SENDFILE-VULN',
    title: 'Flask send_file path traversal with raw route parameter',
    category: 'Path Traversal',
    subcategory: 'flask-send-file',
    description: 'Flask download route calls send_file on unsanitized joined path.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PY-SYN-20-PATH-SENDFROMDIR-CLEAN',
    complexity: 'direct',
    expectedFile: 'downloads.py',
    expectedRuleIds: ['PY-PATH-TRAVERSAL'],
    expectedVulnFamilies: ['path-traversal'],
    expectedCwe: 'CWE-22',
    expectedEvidence: 'return send_file(os.path.join("/srv/exports", filename))',
    files: [
      {
        path: 'downloads.py',
        content: `import os
from flask import Flask, send_file

app = Flask(__name__)

@app.get("/export/<path:filename>")
def export_file(filename):
    return send_file(os.path.join("/srv/exports", filename))
`,
      },
    ],
  },
  {
    id: 'PY-SYN-20-PATH-SENDFROMDIR-CLEAN',
    title: 'Flask safe send_from_directory download',
    category: 'Path Traversal',
    subcategory: 'flask-send-from-directory',
    description: 'Flask download route uses built-in safe send_from_directory with fixed directory.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PY-SYN-19-PATH-SENDFILE-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'downloads.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'return send_from_directory("/srv/exports", filename)',
    files: [
      {
        path: 'downloads.py',
        content: `from flask import Flask, send_from_directory

app = Flask(__name__)

@app.get("/export/<path:filename>")
def export_file(filename):
    return send_from_directory("/srv/exports", filename)
`,
      },
    ],
  },

  // ── F. Unsafe Deserialization (pickle, yaml) ────────────────────────────
  {
    id: 'PY-SYN-21-DESER-PICKLE-VULN',
    title: 'Flask unsafe pickle.loads deserialization of HTTP request body',
    category: 'Unsafe Deserialization',
    subcategory: 'flask-pickle-loads',
    description: 'Flask route passes raw request.get_data() directly to pickle.loads.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PY-SYN-22-DESER-JSON-CLEAN',
    complexity: 'direct',
    expectedFile: 'importer.py',
    expectedRuleIds: ['PY-UNSAFE-DESER'],
    expectedVulnFamilies: ['unsafe-deserialization'],
    expectedCwe: 'CWE-502',
    expectedEvidence: 'obj = pickle.loads(raw)',
    files: [
      {
        path: 'importer.py',
        content: `import pickle
from flask import Flask, request, jsonify

app = Flask(__name__)

@app.post("/import-state")
def import_state():
    raw = request.get_data()
    obj = pickle.loads(raw)
    return jsonify({"loaded": str(type(obj))})
`,
      },
    ],
  },
  {
    id: 'PY-SYN-22-DESER-JSON-CLEAN',
    title: 'Flask safe JSON deserialization of request body',
    category: 'Unsafe Deserialization',
    subcategory: 'flask-json-loads',
    description: 'Flask route parses request body using json.loads instead of pickle.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PY-SYN-21-DESER-PICKLE-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'importer.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'obj = json.loads(raw)',
    files: [
      {
        path: 'importer.py',
        content: `import json
from flask import Flask, request, jsonify

app = Flask(__name__)

@app.post("/import-state")
def import_state():
    raw = request.get_data(as_text=True)
    obj = json.loads(raw)
    return jsonify({"loaded": list(obj.keys())})
`,
      },
    ],
  },
  {
    id: 'PY-SYN-23-DESER-YAML-VULN',
    title: 'FastAPI unsafe yaml.load without SafeLoader',
    category: 'Unsafe Deserialization',
    subcategory: 'fastapi-yaml-load',
    description: 'FastAPI route calls yaml.load(config_text, Loader=yaml.Loader) on untrusted input.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PY-SYN-24-DESER-YAML-CLEAN',
    complexity: 'direct',
    expectedFile: 'config_api.py',
    expectedRuleIds: ['PY-UNSAFE-DESER'],
    expectedVulnFamilies: ['unsafe-deserialization'],
    expectedCwe: 'CWE-502',
    expectedEvidence: 'yaml.load(config_text, Loader=yaml.Loader)',
    files: [
      {
        path: 'config_api.py',
        content: `import yaml
from fastapi import FastAPI

app = FastAPI()

@app.post("/parse-yaml")
async def parse_yaml(config_text: str):
    parsed = yaml.load(config_text, Loader=yaml.Loader)
    return {"parsed": parsed}
`,
      },
    ],
  },
  {
    id: 'PY-SYN-24-DESER-YAML-CLEAN',
    title: 'FastAPI safe yaml.safe_load deserialization',
    category: 'Unsafe Deserialization',
    subcategory: 'fastapi-yaml-safe-load',
    description: 'FastAPI route parses YAML safely via yaml.safe_load.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PY-SYN-23-DESER-YAML-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'config_api.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'yaml.safe_load(config_text)',
    files: [
      {
        path: 'config_api.py',
        content: `import yaml
from fastapi import FastAPI

app = FastAPI()

@app.post("/parse-yaml")
async def parse_yaml(config_text: str):
    parsed = yaml.safe_load(config_text)
    return {"parsed": parsed}
`,
      },
    ],
  },

  // ── G. Dynamic Code Execution ───────────────────────────────────────────
  {
    id: 'PY-SYN-25-CODE-EXEC-EVAL-VULN',
    title: 'Flask dynamic code execution via eval() on query expression',
    category: 'Dynamic Code Execution',
    subcategory: 'flask-eval',
    description: 'Flask calculator endpoint passes untrusted formula string to eval().',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PY-SYN-26-CODE-EXEC-LITERAL-CLEAN',
    complexity: 'direct',
    expectedFile: 'calc.py',
    expectedRuleIds: ['PY-CODE-EXEC'],
    expectedVulnFamilies: ['code-execution'],
    expectedCwe: 'CWE-94',
    expectedEvidence: 'result = eval(expr)',
    files: [
      {
        path: 'calc.py',
        content: `from flask import Flask, request, jsonify

app = Flask(__name__)

@app.get("/calc")
def calc():
    expr = request.args.get("expr", "1+1")
    result = eval(expr)
    return jsonify({"result": result})
`,
      },
    ],
  },
  {
    id: 'PY-SYN-26-CODE-EXEC-LITERAL-CLEAN',
    title: 'Flask safe ast.literal_eval parsing',
    category: 'Dynamic Code Execution',
    subcategory: 'flask-literal-eval',
    description: 'Flask route uses ast.literal_eval instead of eval().',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PY-SYN-25-CODE-EXEC-EVAL-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'calc.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'ast.literal_eval(expr)',
    files: [
      {
        path: 'calc.py',
        content: `import ast
from flask import Flask, request, jsonify

app = Flask(__name__)

@app.get("/parse-literal")
def parse_literal():
    expr = request.args.get("expr", "1")
    result = ast.literal_eval(expr)
    return jsonify({"result": result})
`,
      },
    ],
  },

  // ── H. Server-Side Template Injection (SSTI) ────────────────────────────
  {
    id: 'PY-SYN-27-SSTI-FLASK-VULN',
    title: 'Flask SSTI via render_template_string with f-string user input',
    category: 'SSTI',
    subcategory: 'flask-render-template-string',
    description: 'Flask greeting route interpolates query param directly into render_template_string template source.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PY-SYN-28-SSTI-RENDER-TEMPLATE-CLEAN',
    complexity: 'direct',
    expectedFile: 'greet.py',
    expectedRuleIds: ['PY-SSTI'],
    expectedVulnFamilies: ['ssti'],
    expectedCwe: 'CWE-1336',
    expectedEvidence: 'render_template_string(f"<h1>Hello {name}</h1>")',
    files: [
      {
        path: 'greet.py',
        content: `from flask import Flask, request, render_template_string

app = Flask(__name__)

@app.get("/greet")
def greet():
    name = request.args.get("name", "Guest")
    return render_template_string(f"<h1>Hello {name}</h1>")
`,
      },
    ],
  },
  {
    id: 'PY-SYN-28-SSTI-RENDER-TEMPLATE-CLEAN',
    title: 'Flask safe render_template with context variable binding',
    category: 'SSTI',
    subcategory: 'flask-render-template-safe',
    description: 'Flask route passes untrusted name solely as a template context variable to render_template.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PY-SYN-27-SSTI-FLASK-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'greet.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'render_template("greet.html", name=name)',
    files: [
      {
        path: 'greet.py',
        content: `from flask import Flask, request, render_template

app = Flask(__name__)

@app.get("/greet")
def greet():
    name = request.args.get("name", "Guest")
    return render_template("greet.html", name=name)
`,
      },
    ],
  },

  // ── I. XSS (Django mark_safe, FastAPI HTMLResponse, Jinja2 autoescape) ──
  {
    id: 'PY-SYN-29-XSS-DJANGO-MARKSAFE-VULN',
    title: 'Django XSS via mark_safe on untrusted query parameter',
    category: 'XSS',
    subcategory: 'django-mark-safe',
    description: 'Django view wraps request.GET bio input in mark_safe without escaping.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PY-SYN-30-XSS-DJANGO-ESCAPED-CLEAN',
    complexity: 'direct',
    expectedFile: 'profiles/views.py',
    expectedRuleIds: ['PY-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: 'mark_safe(f"<p>{bio}</p>")',
    files: [
      {
        path: 'profiles/urls.py',
        content: `from django.urls import path
from . import views
urlpatterns = [path("bio/", views.show_bio)]
`,
      },
      {
        path: 'profiles/views.py',
        content: `from django.http import HttpResponse
from django.utils.safestring import mark_safe

def show_bio(request):
    bio = request.GET.get("bio", "")
    html_snippet = mark_safe(f"<p>{bio}</p>")
    return HttpResponse(html_snippet)
`,
      },
    ],
  },
  {
    id: 'PY-SYN-30-XSS-DJANGO-ESCAPED-CLEAN',
    title: 'Django XSS prevented by html.escape before HttpResponse',
    category: 'XSS',
    subcategory: 'django-html-escape',
    description: 'Django view escapes untrusted input with html.escape before embedding in HTML.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PY-SYN-29-XSS-DJANGO-MARKSAFE-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'profiles/views.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'safe_bio = html.escape(bio)',
    files: [
      {
        path: 'profiles/urls.py',
        content: `from django.urls import path
from . import views
urlpatterns = [path("bio/", views.show_bio)]
`,
      },
      {
        path: 'profiles/views.py',
        content: `import html
from django.http import HttpResponse

def show_bio(request):
    bio = request.GET.get("bio", "")
    safe_bio = html.escape(bio)
    return HttpResponse(f"<p>{safe_bio}</p>")
`,
      },
    ],
  },
  {
    id: 'PY-SYN-31-XSS-FASTAPI-HTML-VULN',
    title: 'FastAPI reflected XSS via unescaped HTMLResponse',
    category: 'XSS',
    subcategory: 'fastapi-html-response',
    description: 'FastAPI route interpolates query string directly into HTMLResponse.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PY-SYN-32-XSS-FASTAPI-ESCAPED-CLEAN',
    complexity: 'direct',
    expectedFile: 'search.py',
    expectedRuleIds: ['PY-XSS'],
    expectedVulnFamilies: ['xss'],
    expectedCwe: 'CWE-79',
    expectedEvidence: 'HTMLResponse(f"<h2>Results for {q}</h2>")',
    files: [
      {
        path: 'search.py',
        content: `from fastapi import FastAPI
from fastapi.responses import HTMLResponse

app = FastAPI()

@app.get("/search")
async def search(q: str):
    return HTMLResponse(f"<h2>Results for {q}</h2>")
`,
      },
    ],
  },
  {
    id: 'PY-SYN-32-XSS-FASTAPI-ESCAPED-CLEAN',
    title: 'FastAPI HTMLResponse safely escaped with html.escape',
    category: 'XSS',
    subcategory: 'fastapi-html-escaped',
    description: 'FastAPI route escapes query string with html.escape before returning HTMLResponse.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PY-SYN-31-XSS-FASTAPI-HTML-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'search.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'HTMLResponse(f"<h2>Results for {html.escape(q)}</h2>")',
    files: [
      {
        path: 'search.py',
        content: `import html
from fastapi import FastAPI
from fastapi.responses import HTMLResponse

app = FastAPI()

@app.get("/search")
async def search(q: str):
    return HTMLResponse(f"<h2>Results for {html.escape(q)}</h2>")
`,
      },
    ],
  },

  // ── J. Open Redirect ────────────────────────────────────────────────────
  {
    id: 'PY-SYN-33-REDIRECT-DJANGO-VULN',
    title: 'Django open redirect from unvalidated request.GET next parameter',
    category: 'Open Redirect',
    subcategory: 'django-redirect',
    description: 'Django login redirect passes untrusted next URL directly to redirect().',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PY-SYN-34-REDIRECT-DJANGO-CLEAN',
    complexity: 'direct',
    expectedFile: 'accounts/views.py',
    expectedRuleIds: ['PY-OPEN-REDIRECT'],
    expectedVulnFamilies: ['open-redirect'],
    expectedCwe: 'CWE-601',
    expectedEvidence: 'return redirect(next_url)',
    files: [
      {
        path: 'accounts/urls.py',
        content: `from django.urls import path
from . import views
urlpatterns = [path("after-login/", views.after_login)]
`,
      },
      {
        path: 'accounts/views.py',
        content: `from django.shortcuts import redirect

def after_login(request):
    next_url = request.GET.get("next", "/")
    return redirect(next_url)
`,
      },
    ],
  },
  {
    id: 'PY-SYN-34-REDIRECT-DJANGO-CLEAN',
    title: 'Django redirect validated with url_has_allowed_host_and_scheme',
    category: 'Open Redirect',
    subcategory: 'django-redirect-validated',
    description: 'Django view checks url_has_allowed_host_and_scheme before calling redirect().',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PY-SYN-33-REDIRECT-DJANGO-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'accounts/views.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'if not url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}):',
    files: [
      {
        path: 'accounts/urls.py',
        content: `from django.urls import path
from . import views
urlpatterns = [path("after-login/", views.after_login)]
`,
      },
      {
        path: 'accounts/views.py',
        content: `from django.shortcuts import redirect
from django.utils.http import url_has_allowed_host_and_scheme

def after_login(request):
    next_url = request.GET.get("next", "/")
    if not url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}):
        return redirect("/")
    return redirect(next_url)
`,
      },
    ],
  },

  // ── K. File Upload Security ─────────────────────────────────────────────
  {
    id: 'PY-SYN-35-UPLOAD-FLASK-VULN',
    title: 'Flask insecure file upload saving raw uploaded filename',
    category: 'File Upload',
    subcategory: 'flask-raw-filename',
    description: 'Flask upload route joins raw request.files["avatar"].filename into destination path without secure_filename.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PY-SYN-36-UPLOAD-FLASK-CLEAN',
    complexity: 'direct',
    expectedFile: 'uploads.py',
    expectedRuleIds: ['PY-FILE-UPLOAD'],
    expectedVulnFamilies: ['file-upload'],
    expectedCwe: 'CWE-434',
    expectedEvidence: 'uploaded.save(os.path.join("/srv/uploads", uploaded.filename))',
    files: [
      {
        path: 'uploads.py',
        content: `import os
from flask import Flask, request

app = Flask(__name__)

@app.post("/upload")
def upload_avatar():
    uploaded = request.files["avatar"]
    dest = os.path.join("/srv/uploads", uploaded.filename)
    uploaded.save(dest)
    return {"saved": True}
`,
      },
    ],
  },
  {
    id: 'PY-SYN-36-UPLOAD-FLASK-CLEAN',
    title: 'Flask safe file upload using werkzeug secure_filename',
    category: 'File Upload',
    subcategory: 'flask-secure-filename',
    description: 'Flask upload sanitizes filename with secure_filename before saving.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PY-SYN-35-UPLOAD-FLASK-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'uploads.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'safe_name = secure_filename(uploaded.filename)',
    files: [
      {
        path: 'uploads.py',
        content: `import os
from flask import Flask, request
from werkzeug.utils import secure_filename

app = Flask(__name__)

@app.post("/upload")
def upload_avatar():
    uploaded = request.files["avatar"]
    safe_name = secure_filename(uploaded.filename)
    dest = os.path.join("/srv/uploads", safe_name)
    uploaded.save(dest)
    return {"saved": True}
`,
      },
    ],
  },

  // ── L. Insecure Configuration ───────────────────────────────────────────
  {
    id: 'PY-SYN-37-CONFIG-DJANGO-DEBUG-VULN',
    title: 'Django settings.py hardcoded DEBUG=True and ALLOWED_HOSTS=["*"]',
    category: 'Insecure Configuration',
    subcategory: 'django-debug-hosts',
    description: 'Django settings hardcodes DEBUG=True and wildcard ALLOWED_HOSTS.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PY-SYN-38-CONFIG-DJANGO-SAFE-CLEAN',
    complexity: 'config_manifest',
    expectedFile: 'project/settings.py',
    expectedRuleIds: ['PY-INSECURE-CONFIG'],
    expectedVulnFamilies: ['insecure-config-debug', 'insecure-config-hosts'],
    expectedCwe: 'CWE-489',
    expectedEvidence: 'DEBUG = True',
    files: [
      {
        path: 'project/settings.py',
        content: `DEBUG = True
ALLOWED_HOSTS = ["*"]
SESSION_COOKIE_SECURE = True
`,
      },
    ],
  },
  {
    id: 'PY-SYN-38-CONFIG-DJANGO-SAFE-CLEAN',
    title: 'Django hardened production settings.py',
    category: 'Insecure Configuration',
    subcategory: 'django-hardened-settings',
    description: 'Django settings sets DEBUG=False, explicit ALLOWED_HOSTS, and secure cookie flags.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PY-SYN-37-CONFIG-DJANGO-DEBUG-VULN',
    complexity: 'config_manifest',
    expectedFile: 'project/settings.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'DEBUG = False',
    files: [
      {
        path: 'project/settings.py',
        content: `DEBUG = False
ALLOWED_HOSTS = ["app.example.com"]
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
`,
      },
    ],
  },
  {
    id: 'PY-SYN-39-CONFIG-FASTAPI-CORS-VULN',
    title: 'FastAPI CORSMiddleware wildcard origin with allow_credentials=True',
    category: 'Insecure Configuration',
    subcategory: 'fastapi-cors-wildcard-creds',
    description: 'FastAPI enables wildcard CORS alongside allow_credentials=True.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PY-SYN-40-CONFIG-FASTAPI-CORS-CLEAN',
    complexity: 'config_manifest',
    expectedFile: 'main.py',
    expectedRuleIds: ['PY-INSECURE-CONFIG'],
    expectedVulnFamilies: ['cors-wildcard-creds'],
    expectedCwe: 'CWE-942',
    expectedEvidence: 'allow_origins=["*"], allow_credentials=True',
    files: [
      {
        path: 'main.py',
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
`,
      },
    ],
  },
  {
    id: 'PY-SYN-40-CONFIG-FASTAPI-CORS-CLEAN',
    title: 'FastAPI CORSMiddleware with explicit trusted origin allowlist',
    category: 'Insecure Configuration',
    subcategory: 'fastapi-cors-explicit',
    description: 'FastAPI restricts allow_origins to an explicit trusted origin when credentials are enabled.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PY-SYN-39-CONFIG-FASTAPI-CORS-VULN',
    complexity: 'config_manifest',
    expectedFile: 'main.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'allow_origins=["https://portal.example.com"]',
    files: [
      {
        path: 'main.py',
        content: `from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://portal.example.com"],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
)
`,
      },
    ],
  },

  // ── M. Authentication & IDOR / BOLA (Flask, Django, FastAPI Cross-File) ──
  {
    id: 'PY-SYN-41-IDOR-FLASK-CROSSFILE-VULN',
    title: 'Flask cross-file IDOR on authenticated invoice endpoint',
    category: 'IDOR / BOLA',
    subcategory: 'flask-cross-file-idor',
    description: 'Authenticated Flask route loads invoice by ID through a repository without checking owner_id.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PY-SYN-42-IDOR-FLASK-OWNER-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'routes/invoices.py',
    expectedRuleIds: ['PY-IDOR-BOLA'],
    expectedVulnFamilies: ['idor-bola'],
    expectedCwe: 'CWE-639',
    expectedEvidence: 'get_invoice_by_id(invoice_id)',
    files: [
      {
        path: 'routes/invoices.py',
        content: `from flask import Blueprint, jsonify
from flask_login import login_required, current_user
from repos.invoice_repo import get_invoice_by_id

bp = Blueprint("invoices", __name__)

@bp.get("/api/invoices/<int:invoice_id>")
@login_required
def get_invoice(invoice_id):
    inv = get_invoice_by_id(invoice_id)
    return jsonify({"id": inv.id, "total": inv.total, "viewer": current_user.id})
`,
      },
      {
        path: 'repos/invoice_repo.py',
        content: `from models import Invoice

def get_invoice_by_id(invoice_id):
    return Invoice.query.get(invoice_id)
`,
      },
    ],
  },
  {
    id: 'PY-SYN-42-IDOR-FLASK-OWNER-CLEAN',
    title: 'Flask cross-file invoice endpoint with explicit ownership check',
    category: 'IDOR / BOLA',
    subcategory: 'flask-owner-verified',
    description: 'Authenticated Flask route verifies invoice.owner_id == current_user.id before returning data.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PY-SYN-41-IDOR-FLASK-CROSSFILE-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'routes/invoices.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'if inv.owner_id != current_user.id: abort(403)',
    files: [
      {
        path: 'routes/invoices.py',
        content: `from flask import Blueprint, jsonify, abort
from flask_login import login_required, current_user
from repos.invoice_repo import get_invoice_by_id

bp = Blueprint("invoices", __name__)

@bp.get("/api/invoices/<int:invoice_id>")
@login_required
def get_invoice(invoice_id):
    inv = get_invoice_by_id(invoice_id)
    if inv.owner_id != current_user.id:
        abort(403)
    return jsonify({"id": inv.id, "total": inv.total})
`,
      },
      {
        path: 'repos/invoice_repo.py',
        content: `from models import Invoice

def get_invoice_by_id(invoice_id):
    return Invoice.query.get(invoice_id)
`,
      },
    ],
  },
  {
    id: 'PY-SYN-43-IDOR-DJANGO-VULN',
    title: 'Django authenticated view missing owner scoping on get_object_or_404',
    category: 'IDOR / BOLA',
    subcategory: 'django-idor',
    description: 'Django @login_required view fetches Order by pk without scoping to request.user.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PY-SYN-44-IDOR-DJANGO-OWNER-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'orders/views.py',
    expectedRuleIds: ['PY-IDOR-BOLA'],
    expectedVulnFamilies: ['idor-bola'],
    expectedCwe: 'CWE-639',
    expectedEvidence: 'get_object_or_404(Order, pk=order_id)',
    files: [
      {
        path: 'orders/urls.py',
        content: `from django.urls import path
from . import views
urlpatterns = [path("orders/<int:order_id>/", views.order_detail)]
`,
      },
      {
        path: 'orders/views.py',
        content: `from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404
from django.http import JsonResponse
from .models import Order

@login_required
def order_detail(request, order_id):
    order = get_object_or_404(Order, pk=order_id)
    return JsonResponse({"id": order.id, "amount": order.amount})
`,
      },
    ],
  },
  {
    id: 'PY-SYN-44-IDOR-DJANGO-OWNER-CLEAN',
    title: 'Django view properly scoped by owner=request.user',
    category: 'IDOR / BOLA',
    subcategory: 'django-owner-scoped',
    description: 'Django view scopes get_object_or_404(Order, pk=order_id, owner=request.user).',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PY-SYN-43-IDOR-DJANGO-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'orders/views.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'get_object_or_404(Order, pk=order_id, owner=request.user)',
    files: [
      {
        path: 'orders/urls.py',
        content: `from django.urls import path
from . import views
urlpatterns = [path("orders/<int:order_id>/", views.order_detail)]
`,
      },
      {
        path: 'orders/views.py',
        content: `from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404
from django.http import JsonResponse
from .models import Order

@login_required
def order_detail(request, order_id):
    order = get_object_or_404(Order, pk=order_id, owner=request.user)
    return JsonResponse({"id": order.id, "amount": order.amount})
`,
      },
    ],
  },
  {
    id: 'PY-SYN-45-IDOR-FASTAPI-VULN',
    title: 'FastAPI Depends(get_current_user) endpoint lacking tenant/owner check',
    category: 'IDOR / BOLA',
    subcategory: 'fastapi-depends-idor',
    description: 'FastAPI endpoint authenticates caller via Depends(get_current_user) but fetches document by ID without ownership validation.',
    supportStatus: 'supported',
    expectedResult: 'vulnerable',
    controlPairId: 'PY-SYN-46-IDOR-FASTAPI-ADMIN-CLEAN',
    complexity: 'cross_file',
    expectedFile: 'routers/docs.py',
    expectedRuleIds: ['PY-IDOR-BOLA'],
    expectedVulnFamilies: ['idor-bola'],
    expectedCwe: 'CWE-639',
    expectedEvidence: 'db.get(Document, doc_id)',
    files: [
      {
        path: 'deps/auth.py',
        content: `def get_current_user():
    return {"id": 1, "role": "member"}
`,
      },
      {
        path: 'routers/docs.py',
        content: `from fastapi import APIRouter, Depends
from deps.auth import get_current_user
from models import Document

router = APIRouter(prefix="/api")

@router.get("/documents/{doc_id}")
async def get_document(doc_id: int, user=Depends(get_current_user), db=None):
    doc = db.get(Document, doc_id)
    return {"id": doc.id, "content": doc.content}
`,
      },
    ],
  },
  {
    id: 'PY-SYN-46-IDOR-FASTAPI-ADMIN-CLEAN',
    title: 'FastAPI endpoint protected by cross-file Depends(require_admin)',
    category: 'IDOR / BOLA',
    subcategory: 'fastapi-admin-guard',
    description: 'FastAPI route enforces admin privileges in cross-file dependency require_admin.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    controlPairId: 'PY-SYN-45-IDOR-FASTAPI-VULN',
    complexity: 'sanitizer_valid',
    expectedFile: 'routers/docs.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'if not user.is_admin: raise HTTPException(403)',
    files: [
      {
        path: 'deps/auth.py',
        content: `from fastapi import HTTPException

def require_admin(user=None):
    if not user.is_admin:
        raise HTTPException(status_code=403, detail="Admin only")
    return user
`,
      },
      {
        path: 'routers/docs.py',
        content: `from fastapi import APIRouter, Depends
from deps.auth import require_admin
from models import Document

router = APIRouter(prefix="/api")

@router.get("/documents/{doc_id}")
async def get_document(doc_id: int, admin=Depends(require_admin), db=None):
    doc = db.get(Document, doc_id)
    return {"id": doc.id, "content": doc.content}
`,
      },
    ],
  },
  {
    id: 'PY-SYN-47-IDOR-PUBLIC-CATALOG-CLEAN',
    title: 'Public product catalog :id endpoint must not trigger IDOR false positive',
    category: 'IDOR / BOLA',
    subcategory: 'public-catalog-control',
    description: 'Unauthenticated public catalog route retrieves product by ID; intentionally public.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    complexity: 'false_positive_control',
    expectedFile: 'catalog.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'GET /products/<int:product_id>',
    files: [
      {
        path: 'catalog.py',
        content: `from flask import Flask, jsonify
from models import Product

app = Flask(__name__)

@app.get("/products/<int:product_id>")
def show_product(product_id):
    p = Product.query.get(product_id)
    return jsonify({"id": p.id, "name": p.name})
`,
      },
    ],
  },
  {
    id: 'PY-SYN-48-MALFORMED-RESILIENCE-CLEAN',
    title: 'Malformed Python file gracefully handled while valid sibling file still analyzed',
    category: 'Parser Resilience',
    subcategory: 'syntax-error-isolation',
    description: 'Repository with one syntactically invalid .py file and one clean Flask module must not crash.',
    supportStatus: 'supported',
    expectedResult: 'clean',
    complexity: 'false_positive_control',
    expectedFile: 'app.py',
    expectedRuleIds: [],
    expectedVulnFamilies: [],
    expectedEvidence: 'SyntaxError isolated per file',
    files: [
      {
        path: 'broken_legacy.py',
        content: `def legacy(x):\n    print "python 2 syntax error"\n`,
      },
      {
        path: 'app.py',
        content: `from flask import Flask

app = Flask(__name__)

@app.get("/health")
def health():
    return {"status": "ok"}
`,
      },
    ],
  },
];
