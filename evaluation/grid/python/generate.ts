/**
 * Deterministic case generator for the Python engine.
 *
 * A case is one point of: vulnerability class x input source x propagation x sink variant x protection.
 * The expected result follows from the dimensions alone: a finding is expected exactly when the input is
 * attacker controlled and the protection is absent or ineffective. Names are drawn from a seeded list so no
 * rule can depend on them.
 */
import { policyCases } from './policy';

export interface GridCase {
  id: string;
  dims: Record<string, string>;
  files: Record<string, string>;
  expected: boolean;
  /** Any of these CWEs counts as the class being reported. */
  cwes: string[];
}

export function seeded(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const WORDS = [
  'amber', 'birch', 'cobalt', 'delta', 'ember', 'fjord', 'garnet', 'harbor', 'indigo', 'juniper', 'kelp', 'lumen',
  'marble', 'nimbus', 'onyx', 'pollen', 'quartz', 'raven', 'saffron', 'tundra', 'umber', 'violet', 'willow', 'zephyr',
];

/** Fresh identifiers, unique within one case. */
export function namer(rand: () => number): (prefix?: string) => string {
  const used = new Set<string>();
  return (prefix = '') => {
    for (;;) {
      const name = `${prefix}${WORDS[Math.floor(rand() * WORDS.length)]}_${WORDS[Math.floor(rand() * WORDS.length)]}`;
      if (!used.has(name)) { used.add(name); return name; }
    }
  };
}

const indent = (lines: string[], by = '    ') => lines.flatMap((l) => l.split('\n')).map((l) => (l ? by + l : l));

// ── Sources ─────────────────────────────────────────────────────────────────

interface Framework {
  id: string;
  /** Attacker controlled. */
  hostile: boolean;
  reads: ((key: string) => string)[];
  /** Turns the response expression into statements that send it. */
  html?: (expr: string) => string[];
  redirect?: (expr: string) => string[];
  plain: (expr: string) => string[];
  reject: string[];
  canAsync: boolean;
  /** Wraps the handler body into files. */
  build: (p: { n: (prefix?: string) => string; imports: string[]; top: string[]; body: string[]; isAsync: boolean; key: string }) => Record<string, string>;
}

const FILE = (imports: string[], ...blocks: string[][]) => [...new Set(imports), '', ...blocks.flatMap((b) => [...b, ''])].join('\n');

function flaskLike(id: string, hostile: boolean, reads: Framework['reads']): Framework {
  return {
    id, hostile, reads, canAsync: true,
    html: (e) => [`return ${e}`],
    redirect: (e) => [`return redirect(${e})`],
    plain: (e) => [`return str(${e})`],
    reject: ['return "rejected", 400'],
    build: ({ n, imports, top, body, isAsync }) => {
      const app = n();
      return {
        'app.py': FILE(['from flask import Flask, request, redirect', 'import os', ...imports], [`${app} = Flask(__name__)`], top, [
          `@${app}.route("/${n()}", methods=["GET", "POST"])`, `${isAsync ? 'async ' : ''}def ${n()}():`, ...indent(body),
        ]),
      };
    },
  };
}

export const FRAMEWORKS: Framework[] = [
  flaskLike('flask', true, [
    (k) => `request.args.get("${k}")`, (k) => `request.form["${k}"]`, (k) => `request.json["${k}"]`,
    (k) => `request.headers.get("X-${k}")`, (k) => `request.cookies.get("${k}")`, (k) => `request.values.get("${k}", "")`,
    (k) => `request.get_json()["${k}"]`,
  ]),
  {
    id: 'django', hostile: true, canAsync: true,
    reads: [(k) => `request.GET.get("${k}")`, (k) => `request.POST["${k}"]`, (k) => `request.COOKIES.get("${k}")`, (k) => `request.META.get("HTTP_${k.toUpperCase()}")`, (k) => `request.GET["${k}"]`],
    html: (e) => [`return HttpResponse(${e})`],
    redirect: (e) => [`return redirect(${e})`],
    plain: (e) => [`return HttpResponse(str(${e}), content_type="text/plain")`],
    reject: ['return HttpResponse(status=400)'],
    build: ({ n, imports, top, body, isAsync }) => {
      const view = n();
      return {
        'web/views.py': FILE(['from django.http import HttpResponse', 'from django.shortcuts import redirect', 'import os', ...imports], top, [
          `${isAsync ? 'async ' : ''}def ${view}(request):`, ...indent(body),
        ]),
        'web/urls.py': FILE(['from django.urls import path', 'from . import views'], [`urlpatterns = [path("${n()}/", views.${view})]`]),
      };
    },
  },
  {
    id: 'drf', hostile: true, canAsync: false,
    reads: [(k) => `request.query_params.get("${k}")`, (k) => `request.data.get("${k}")`, (k) => `request.data["${k}"]`],
    html: (e) => [`return HttpResponse(${e})`],
    redirect: (e) => [`return HttpResponseRedirect(${e})`],
    plain: (e) => [`return Response({"value": str(${e})})`],
    reject: ['return Response(status=400)'],
    build: ({ n, imports, top, body }) => {
      const view = n();
      const cls = view.replace(/(^|_)(\w)/g, (_, __, c: string) => c.toUpperCase());
      return {
        'api/views.py': FILE(['from rest_framework.views import APIView', 'from rest_framework.response import Response', 'from django.http import HttpResponse, HttpResponseRedirect', 'import os', ...imports], top, [
          `class ${cls}(APIView):`, '    def post(self, request):', ...indent(body, '        '),
        ]),
        'api/urls.py': FILE(['from django.urls import path', `from .views import ${cls}`], [`urlpatterns = [path("${n()}/", ${cls}.as_view())]`]),
      };
    },
  },
  {
    id: 'fastapi-param', hostile: true, canAsync: true,
    reads: [(k) => k],
    html: (e) => [`return HTMLResponse(${e})`],
    redirect: (e) => [`return RedirectResponse(${e})`],
    plain: (e) => [`return {"value": str(${e})}`],
    reject: ['raise HTTPException(status_code=400)'],
    build: ({ n, imports, top, body, isAsync, key }) => {
      const app = n();
      const route = n();
      return {
        'main.py': FILE(['from fastapi import FastAPI, HTTPException', 'from fastapi.responses import HTMLResponse, RedirectResponse', 'import os', ...imports], [`${app} = FastAPI()`], top, [
          `@${app}.get("/${route}")`, `${isAsync ? 'async ' : ''}def ${n()}(${key}: str):`, ...indent(body),
        ]),
      };
    },
  },
  {
    id: 'fastapi-request', hostile: true, canAsync: true,
    reads: [(k) => `request.query_params.get("${k}")`, (k) => `request.headers.get("x-${k}")`, (k) => `request.cookies["${k}"]`],
    html: (e) => [`return HTMLResponse(${e})`],
    redirect: (e) => [`return RedirectResponse(${e})`],
    plain: (e) => [`return {"value": str(${e})}`],
    reject: ['raise HTTPException(status_code=400)'],
    build: ({ n, imports, top, body, isAsync }) => {
      const router = n();
      return {
        'routers/items.py': FILE(['from fastapi import APIRouter, HTTPException, Request', 'from fastapi.responses import HTMLResponse, RedirectResponse', 'import os', ...imports], [`${router} = APIRouter()`], top, [
          `@${router}.post("/${n()}")`, `${isAsync ? 'async ' : ''}def ${n()}(request: Request):`, ...indent(body),
        ]),
      };
    },
  },
  {
    id: 'aiohttp', hostile: true, canAsync: true,
    reads: [(k) => `request.query["${k}"]`, (k) => `request.query.get("${k}")`, (k) => `request.match_info["${k}"]`, (k) => `request.headers.get("X-${k}")`, (k) => `(await request.post())["${k}"]`, (k) => `(await request.json())["${k}"]`],
    html: (e) => [`return web.Response(text=${e}, content_type="text/html")`],
    redirect: (e) => [`raise web.HTTPFound(${e})`],
    plain: (e) => [`return web.json_response({"value": str(${e})})`],
    reject: ['raise web.HTTPBadRequest()'],
    build: ({ n, imports, top, body, key }) => {
      const handler = n();
      const app = n();
      return {
        'server.py': FILE(['from aiohttp import web', 'import os', ...imports], top, [`async def ${handler}(request):`, ...indent(body)], [
          `${app} = web.Application()`, `${app}.router.add_get("/${n()}/{${key}}", ${handler})`,
        ]),
      };
    },
  },
  {
    id: 'tornado', hostile: true, canAsync: true,
    reads: [(k) => `self.get_argument("${k}")`, (k) => `self.get_query_argument("${k}")`, (k) => `self.get_body_argument("${k}")`, (k) => `self.request.headers.get("X-${k}")`, (k) => `self.get_cookie("${k}")`],
    html: (e) => [`self.write(${e})`],
    redirect: (e) => [`self.redirect(${e})`],
    plain: (e) => [`self.write({"value": str(${e})})`],
    reject: ['self.set_status(400)', 'return'],
    build: ({ n, imports, top, body, isAsync }) => {
      const cls = `H${n()}`;
      return {
        'handlers.py': FILE(['import tornado.web', 'import os', ...imports], top, [
          `class ${cls}(tornado.web.RequestHandler):`, `    ${isAsync ? 'async ' : ''}def get(self):`, ...indent(body, '        '),
        ], [`${n()} = tornado.web.Application([(r"/${n()}", ${cls})])`]),
      };
    },
  },
  {
    id: 'stdlib', hostile: true, canAsync: false,
    reads: [(k) => `parse_qs(urlparse(self.path).query)["${k}"][0]`, (k) => `dict(parse_qsl(urlparse(self.path).query)).get("${k}")`, (k) => `self.headers.get("X-${k}")`, (k) => `self.headers["X-${k}"]`],
    html: (e) => ['self.send_response(200)', 'self.send_header("Content-Type", "text/html")', 'self.end_headers()', `self.wfile.write((${e}).encode())`],
    redirect: (e) => ['self.send_response(302)', `self.send_header("Location", ${e})`, 'self.end_headers()'],
    plain: (e) => ['self.send_response(200)', 'self.send_header("Content-Type", "text/plain")', 'self.end_headers()', `self.wfile.write(str(${e}).encode())`],
    reject: ['self.send_error(400)', 'return'],
    build: ({ n, imports, top, body }) => {
      const cls = `H${n()}`;
      return {
        'httpd.py': FILE(['from http.server import BaseHTTPRequestHandler, HTTPServer', 'from urllib.parse import urlparse, parse_qs, parse_qsl', 'import os', ...imports], top, [
          `class ${cls}(BaseHTTPRequestHandler):`, '    def do_GET(self):', ...indent(body, '        '),
        ], [`HTTPServer(("127.0.0.1", 8000), ${cls}).serve_forever()`]),
      };
    },
  },
  {
    id: 'celery', hostile: true, canAsync: false,
    reads: [(k) => k],
    plain: (e) => [`return str(${e})`],
    reject: ['return None'],
    build: ({ n, imports, top, body, key }) => {
      const task = n();
      const app = n();
      const module = n();
      return {
        [`${module}.py`]: FILE(['from celery import Celery', 'import os', ...imports], [`${app} = Celery("jobs")`], top, [`@${app}.task`, `def ${task}(${key}):`, ...indent(body)]),
        'app.py': FILE(['from flask import Flask, request', `from ${module} import ${task}`], ['web = Flask(__name__)'], [
          `@web.route("/${n()}")`, `def ${n()}():`, `    ${task}.delay(request.args.get("${key}"))`, '    return "queued"',
        ]),
      };
    },
  },
  {
    id: 'graphql', hostile: true, canAsync: false,
    reads: [(k) => k],
    plain: (e) => [`return str(${e})`],
    reject: ['return None'],
    build: ({ n, imports, top, body, key }) => ({
      'schema.py': FILE(['import graphene', 'import os', ...imports], top, [
        'class Query(graphene.ObjectType):', `    ${key}_field = graphene.String(${key}=graphene.String())`, '',
        `    def resolve_${key}_field(self, info, ${key}):`, ...indent(body, '        '),
      ], [`${n()} = graphene.Schema(query=Query)`]),
    }),
  },
  // Operator-supplied configuration: the same code, not attacker controlled.
  flaskLike('env', false, [(k) => `os.environ.get("${k.toUpperCase()}", "")`, (k) => `os.getenv("${k.toUpperCase()}", "")`]),
];

// ── Sinks and protections ───────────────────────────────────────────────────

interface SinkCtx { n: (prefix?: string) => string; fw: Framework }
interface Protection {
  id: string;
  effective: boolean;
  /** Statements run before the sink; may reject. `v` is the value variable. */
  guard?: (v: string, c: SinkCtx) => { top?: string[]; imports?: string[]; lines: string[] };
  /** Replaces the value. */
  wrap?: (v: string) => { imports?: string[]; expr: string };
  /** Replaces the sink statement. */
  sink?: (v: string, c: SinkCtx) => Sink;
}
interface Sink { imports?: string[]; top?: string[]; lines: string[] }
interface SinkVariant { id: string; respond?: 'html' | 'redirect'; make: (v: string, c: SinkCtx) => Sink }
interface VulnClass { id: string; cwes: string[]; sinks: SinkVariant[]; protections: Protection[] }

const reject = (cond: string, c: SinkCtx) => [`if ${cond}:`, ...indent(c.fw.reject)];
const simple = (c: SinkCtx, imports: string[], stmt: string): Sink => ({ imports, lines: [stmt.startsWith('=') ? '' : stmt, ...c.fw.plain('1')].filter(Boolean) });
const query = (imports: string[], lines: string[], c: SinkCtx): Sink => ({ imports, lines: [...lines, ...c.fw.plain('1')] });

const choices = (literal: string): Protection['guard'] => (v, c) => {
  const name = c.n().toUpperCase();
  return { top: [`${name} = ${literal}`], lines: reject(`${v} not in ${name}`, c) };
};
const allow: Protection = { id: 'constant-allowlist', effective: true, guard: choices('{"alpha", "beta", "gamma"}') };
const inlineAllow: Protection = { id: 'inline-allowlist', effective: true, guard: (v, c) => ({ lines: reject(`${v} not in ("alpha", "beta")`, c) }) };
const regexAllow: Protection = { id: 'regex-fullmatch', effective: true, guard: (v, c) => ({ imports: ['import re'], lines: reject(`not re.fullmatch(r"[a-z0-9]{1,32}", ${v})`, c) }) };
const isAlnum: Protection = { id: 'isalnum', effective: true, guard: (v, c) => ({ lines: reject(`not ${v}.isalnum()`, c) }) };
const intCast: Protection = { id: 'int-cast', effective: true, wrap: (v) => ({ expr: `str(int(${v}))` }) };
const mapped: Protection = { id: 'lookup-table', effective: true, guard: (v, c) => {
  const name = c.n().toUpperCase();
  return { top: [`${name} = {"a": "alpha", "b": "beta"}`], lines: [`${v} = ${name}.get(${v}, "alpha")`] };
} };
const stripFake: Protection = { id: 'strip', effective: false, wrap: (v) => ({ expr: `${v}.strip()` }) };
const nonEmptyFake: Protection = { id: 'non-empty-check', effective: false, guard: (v, c) => ({ lines: reject(`not ${v}`, c) }) };
const lengthFake: Protection = { id: 'length-check', effective: false, guard: (v, c) => ({ lines: reject(`len(${v}) > 200`, c) }) };
const replaceFake = (a: string, b = ''): Protection => ({ id: 'partial-replace', effective: false, wrap: (v) => ({ expr: `${v}.replace(${a}, "${b}")` }) });
const denyFake = (needle: string): Protection => ({ id: 'blocklist', effective: false, guard: (v, c) => ({ lines: reject(`${needle} in ${v}`, c) }) });

export const CLASSES: VulnClass[] = [
  {
    id: 'sqli', cwes: ['CWE-89'],
    sinks: [
      { id: 'sqlite-execute', make: (v, c) => { const db = c.n(); return query(['import sqlite3'], [`${db} = sqlite3.connect("x.db").cursor()`, `${db}.execute("SELECT * FROM items WHERE name = '" + ${v} + "'")`], c); } },
      { id: 'sqlalchemy-text', make: (v, c) => query(['from sqlalchemy import text, create_engine'], ['engine = create_engine("sqlite://")', 'with engine.connect() as conn:', `    conn.execute(text(f"SELECT * FROM items WHERE name = '{${v}}'"))`], c) },
      { id: 'django-raw', make: (v, c) => query(['from django.db import connection'], ['with connection.cursor() as cur:', `    cur.execute("DELETE FROM items WHERE name = '%s'" % ${v})`], c) },
      { id: 'psycopg-format', make: (v, c) => query(['import psycopg2'], ['cur = psycopg2.connect("dbname=x").cursor()', `cur.execute("UPDATE items SET seen = 1 WHERE name = '{}'".format(${v}))`], c) },
    ],
    protections: [
      allow, inlineAllow, regexAllow, intCast, mapped,
      { id: 'bound-parameter', effective: true, sink: (v, c) => query(['import sqlite3'], ['cur = sqlite3.connect("x.db").cursor()', `cur.execute("SELECT * FROM items WHERE name = ?", (${v},))`], c) },
      { id: 'named-parameter', effective: true, sink: (v, c) => query(['from sqlalchemy import text, create_engine'], ['engine = create_engine("sqlite://")', 'with engine.connect() as conn:', `    conn.execute(text("SELECT * FROM items WHERE name = :name"), {"name": ${v}})`], c) },
      stripFake, lengthFake, replaceFake(`"'"`), replaceFake('";"'), denyFake('";"'),
    ],
  },
  {
    id: 'cmdi', cwes: ['CWE-78', 'CWE-88'],
    sinks: [
      { id: 'os-system', make: (v, c) => simple(c, ['import os'], `os.system("ping -c 1 " + ${v})`) },
      { id: 'subprocess-shell', make: (v, c) => simple(c, ['import subprocess'], `subprocess.run(f"ls {${v}}", shell=True)`) },
      { id: 'sh-c', make: (v, c) => simple(c, ['import subprocess'], `subprocess.check_output(["sh", "-c", "du " + ${v}])`) },
      { id: 'popen', make: (v, c) => simple(c, ['import os'], `os.popen("nslookup %s" % ${v})`) },
      { id: 'popen-class', make: (v, c) => simple(c, ['from subprocess import Popen'], `Popen("cat " + ${v}, shell=True)`) },
    ],
    protections: [
      allow, inlineAllow, regexAllow, intCast, mapped, isAlnum,
      { id: 'shlex-quote', effective: true, wrap: (v) => ({ imports: ['import shlex'], expr: `shlex.quote(${v})` }) },
      { id: 'argument-list', effective: true, sink: (v, c) => simple(c, ['import subprocess'], `subprocess.run(["ping", "-c", "1", "--", ${v}])`) },
      stripFake, nonEmptyFake, replaceFake('";"'), denyFake('";"'),
    ],
  },
  {
    id: 'path', cwes: ['CWE-22', 'CWE-23', 'CWE-73'],
    sinks: [
      { id: 'open-join', make: (v, c) => simple(c, ['import os'], `open(os.path.join("/srv/data", ${v})).read()`) },
      { id: 'open-concat', make: (v, c) => simple(c, [], `open("/srv/data/" + ${v}, "w").write("x")`) },
      { id: 'pathlib', make: (v, c) => simple(c, ['from pathlib import Path'], `(Path("/srv/data") / ${v}).read_text()`) },
      { id: 'os-remove', make: (v, c) => simple(c, ['import os'], `os.remove(f"/srv/data/{${v}}")`) },
      { id: 'rmtree', make: (v, c) => simple(c, ['import shutil'], `shutil.rmtree("/srv/data/" + ${v})`) },
    ],
    protections: [
      allow, regexAllow, intCast, mapped,
      { id: 'basename', effective: true, wrap: (v) => ({ imports: ['import os'], expr: `os.path.basename(${v})` }) },
      { id: 'secure-filename', effective: true, wrap: (v) => ({ imports: ['from werkzeug.utils import secure_filename'], expr: `secure_filename(${v})` }) },
      { id: 'realpath-prefix', effective: true, guard: (v, c) => ({ imports: ['import os'], lines: [`${v} = os.path.realpath(os.path.join("/srv/data", ${v}))`, ...reject(`not ${v}.startswith("/srv/data/")`, c)] }) },
      { id: 'dotdot-and-absolute', effective: true, guard: (v, c) => ({ lines: reject(`".." in ${v} or ${v}.startswith("/")`, c) }) },
      stripFake, lengthFake, replaceFake('"../"'), denyFake('"~"'),
      { id: 'prefix-without-normalise', effective: false, guard: (v, c) => ({ imports: ['import os'], lines: [`${v} = os.path.join("/srv/data", ${v})`, ...reject(`not ${v}.startswith("/srv/data")`, c)] }) },
    ],
  },
  {
    id: 'ssrf', cwes: ['CWE-918'],
    sinks: [
      { id: 'requests-get', make: (v, c) => simple(c, ['import requests'], `requests.get(${v}, timeout=3)`) },
      { id: 'urlopen', make: (v, c) => simple(c, ['import urllib.request'], `urllib.request.urlopen(${v}).read()`) },
      { id: 'httpx', make: (v, c) => simple(c, ['import httpx'], `httpx.post(url=${v}, json={})`) },
      { id: 'session-get', make: (v, c) => query(['import requests'], ['client = requests.Session()', `client.get(${v}, timeout=3)`], c) },
      { id: 'host-position', make: (v, c) => simple(c, ['import requests'], `requests.get(f"https://{${v}}/status", timeout=3)`) },
    ],
    protections: [
      allow, mapped,
      { id: 'host-allowlist', effective: true, guard: (v, c) => { const name = c.n().toUpperCase(); return { imports: ['from urllib.parse import urlparse'], top: [`${name} = {"api.example.com"}`], lines: reject(`urlparse(${v}).hostname not in ${name}`, c) }; } },
      { id: 'fixed-host', effective: true, sink: (v, c) => simple(c, ['import requests'], `requests.get("https://api.example.com/search?q=" + ${v}, timeout=3)`) },
      { id: 'query-parameter', effective: true, sink: (v, c) => simple(c, ['import requests'], `requests.get("https://api.example.com/search", params={"q": ${v}}, timeout=3)`) },
      stripFake, lengthFake, denyFake('"localhost"'), replaceFake('"127.0.0.1"'),
      { id: 'scheme-only', effective: false, guard: (v, c) => ({ lines: reject(`not ${v}.startswith("https://")`, c) }) },
    ],
  },
  {
    id: 'redirect', cwes: ['CWE-601'],
    sinks: [{ id: 'redirect', respond: 'redirect', make: (v) => ({ lines: [v] }) }],
    protections: [
      allow, mapped,
      { id: 'host-and-scheme', effective: true, guard: (v, c) => ({ imports: ['from urllib.parse import urlparse'], lines: [`parsed = urlparse(${v})`, ...reject(`parsed.netloc or parsed.scheme or "\\\\" in ${v}`, c)] }) },
      { id: 'django-safe-url', effective: true, guard: (v, c) => ({ imports: ['from django.utils.http import url_has_allowed_host_and_scheme'], lines: reject(`not url_has_allowed_host_and_scheme(${v}, allowed_hosts={"example.com"})`, c) }) },
      { id: 'relative-prefix', effective: true, wrap: (v) => ({ expr: `"/items/" + ${v}` }) },
      stripFake, lengthFake, denyFake('"evil"'), replaceFake('"http://"'),
      { id: 'slash-prefix-only', effective: false, guard: (v, c) => ({ lines: reject(`not ${v}.startswith("/")`, c) }) },
    ],
  },
  {
    id: 'xss', cwes: ['CWE-79'],
    sinks: [
      { id: 'concat-html', respond: 'html', make: (v) => ({ lines: [`"<h1>" + ${v} + "</h1>"`] }) },
      { id: 'fstring-html', respond: 'html', make: (v) => ({ lines: [`f"<div class='x'>{${v}}</div>"`] }) },
      { id: 'format-html', respond: 'html', make: (v) => ({ lines: [`"<p>{}</p>".format(${v})`] }) },
      { id: 'percent-html', respond: 'html', make: (v) => ({ lines: [`"<b>%s</b>" % ${v}`] }) },
    ],
    protections: [
      allow, intCast, mapped, isAlnum,
      { id: 'html-escape', effective: true, wrap: (v) => ({ imports: ['import html'], expr: `html.escape(${v})` }) },
      { id: 'markupsafe-escape', effective: true, wrap: (v) => ({ imports: ['from markupsafe import escape'], expr: `str(escape(${v}))` }) },
      stripFake, lengthFake, replaceFake('"<script>"'), denyFake('"script"'),
    ],
  },
  {
    id: 'codei', cwes: ['CWE-94', 'CWE-95'],
    sinks: [
      { id: 'eval', make: (v, c) => simple(c, [], `eval("1 + " + ${v})`) },
      { id: 'exec', make: (v, c) => simple(c, [], `exec(${v})`) },
      { id: 'compile-exec', make: (v, c) => query([], [`code = compile(${v}, "x", "exec")`, 'exec(code)'], c) },
      { id: 'import-module', make: (v, c) => simple(c, ['import importlib'], `importlib.import_module(${v})`) },
    ],
    protections: [
      allow, inlineAllow, intCast, mapped, stripFake, lengthFake, denyFake('"import"'), replaceFake('"__"'),
    ],
  },
  {
    id: 'deser', cwes: ['CWE-502'],
    sinks: [
      { id: 'pickle', make: (v, c) => simple(c, ['import pickle', 'import base64'], `pickle.loads(base64.b64decode(${v}))`) },
      { id: 'yaml-load', make: (v, c) => simple(c, ['import yaml'], `yaml.load(${v}, Loader=yaml.Loader)`) },
      { id: 'yaml-unsafe', make: (v, c) => simple(c, ['import yaml'], `yaml.unsafe_load(${v})`) },
      { id: 'jsonpickle', make: (v, c) => simple(c, ['import jsonpickle'], `jsonpickle.decode(${v})`) },
      { id: 'marshal', make: (v, c) => simple(c, ['import marshal'], `marshal.loads(${v}.encode())`) },
    ],
    protections: [
      { id: 'json', effective: true, sink: (v, c) => simple(c, ['import json'], `json.loads(${v})`) },
      { id: 'safe-yaml', effective: true, sink: (v, c) => simple(c, ['import yaml'], `yaml.safe_load(${v})`) },
      { id: 'hmac-verified', effective: true, guard: (v, c) => ({ imports: ['import hmac', 'import hashlib', 'import os'], lines: ['sig, _, payload = ' + v + '.partition(".")', 'expected = hmac.new(os.environb[b"KEY"], payload.encode(), hashlib.sha256).hexdigest()', ...reject('not hmac.compare_digest(sig, expected)', c), `${v} = payload`] }) },
      stripFake, lengthFake, nonEmptyFake,
    ],
  },
  {
    id: 'ssti', cwes: ['CWE-1336', 'CWE-94'],
    sinks: [
      { id: 'render-template-string', make: (v, c) => simple(c, ['from flask import render_template_string'], `render_template_string("<p>Hello " + ${v} + "</p>")`) },
      { id: 'jinja-template', make: (v, c) => simple(c, ['from jinja2 import Template'], `Template(${v}).render()`) },
      { id: 'environment-from-string', make: (v, c) => query(['from jinja2 import Environment'], ['env = Environment(autoescape=True)', `env.from_string("Hi " + ${v}).render()`], c) },
      { id: 'mako', make: (v, c) => simple(c, ['from mako.template import Template'], `Template("Hi " + ${v}).render()`) },
    ],
    protections: [
      { id: 'context-variable', effective: true, sink: (v, c) => simple(c, ['from flask import render_template_string'], `render_template_string("<p>Hello {{ name }}</p>", name=${v})`) },
      allow, intCast, isAlnum, stripFake, lengthFake, replaceFake('"{{"'),
    ],
  },
  {
    id: 'xpath', cwes: ['CWE-643', 'CWE-91'],
    sinks: [
      { id: 'lxml-xpath', make: (v, c) => query(['from lxml import etree'], ['tree = etree.parse("users.xml")', `tree.xpath("//u[@name='" + ${v} + "']")`], c) },
      { id: 'etree-findall', make: (v, c) => query(['import xml.etree.ElementTree as ET'], ['root = ET.parse("users.xml").getroot()', `root.findall(f".//u[@name='{${v}}']")`], c) },
    ],
    protections: [
      { id: 'xpath-variable', effective: true, sink: (v, c) => query(['from lxml import etree'], ['tree = etree.parse("users.xml")', `tree.xpath("//u[@name=$n]", n=${v})`], c) },
      allow, isAlnum, regexAllow, stripFake, lengthFake, replaceFake('";"'),
    ],
  },
  {
    id: 'ldap', cwes: ['CWE-90'],
    sinks: [
      { id: 'search-s', make: (v, c) => query(['import ldap'], ['conn = ldap.initialize("ldap://dc")', `conn.search_s("dc=x", ldap.SCOPE_SUBTREE, "(uid=" + ${v} + ")")`], c) },
      { id: 'ldap3-search', make: (v, c) => query(['from ldap3 import Server, Connection'], ['conn = Connection(Server("dc"))', `conn.search("dc=x", f"(uid={${v}})")`], c) },
    ],
    protections: [
      { id: 'escape-filter', effective: true, wrap: (v) => ({ imports: ['from ldap.filter import escape_filter_chars'], expr: `escape_filter_chars(${v})` }) },
      allow, isAlnum, stripFake, lengthFake, replaceFake('"*"'),
    ],
  },
  {
    id: 'nosqli', cwes: ['CWE-943'],
    sinks: [
      { id: 'where', make: (v, c) => query(['from pymongo import MongoClient'], ['db = MongoClient().app', `db.users.find({"$where": "this.name == '" + ${v} + "'"})`], c) },
      { id: 'where-fstring', make: (v, c) => query(['from pymongo import MongoClient'], ['users = MongoClient().app.users', `users.find_one({"$where": f"this.token == '{${v}}'"})`], c) },
    ],
    protections: [
      { id: 'field-match', effective: true, sink: (v, c) => query(['from pymongo import MongoClient'], ['db = MongoClient().app', `db.users.find({"name": str(${v})})`], c) },
      allow, isAlnum, intCast, stripFake, lengthFake, replaceFake('";"'),
    ],
  },
  {
    id: 'xxe', cwes: ['CWE-611', 'CWE-776'],
    sinks: [
      { id: 'lxml-entities', make: (v, c) => query(['from lxml import etree'], ['parser = etree.XMLParser(resolve_entities=True, no_network=False)', `etree.fromstring(${v}, parser)`], c) },
      { id: 'lxml-dtd', make: (v, c) => simple(c, ['from lxml import etree'], `etree.fromstring(${v}, etree.XMLParser(load_dtd=True, resolve_entities=True))`) },
      { id: 'sax-external', make: (v, c) => query(['import xml.sax', 'from xml.sax.handler import feature_external_ges', 'import io'], ['reader = xml.sax.make_parser()', 'reader.setFeature(feature_external_ges, True)', `reader.parse(io.StringIO(${v}))`], c) },
    ],
    protections: [
      { id: 'entities-off', effective: true, sink: (v, c) => simple(c, ['from lxml import etree'], `etree.fromstring(${v}, etree.XMLParser(resolve_entities=False, no_network=True))`) },
      { id: 'defusedxml', effective: true, sink: (v, c) => simple(c, ['import defusedxml.ElementTree'], `defusedxml.ElementTree.fromstring(${v})`) },
      stripFake, lengthFake, nonEmptyFake,
    ],
  },
];

// ── Propagation ─────────────────────────────────────────────────────────────

interface Flow {
  /** Statements binding `v` from the expression `src`. */
  bind: (v: string, src: string, n: (prefix?: string) => string) => { lines: string[]; top?: string[]; imports?: string[]; modules?: Record<string, string[]> };
  /** The sink statements move into a function of this kind. */
  sinkIn?: 'same-file' | 'module' | 'decorated' | 'method';
  direct?: boolean;
  async?: boolean;
}

export const PROPAGATIONS: Record<string, Flow> = {
  direct: { direct: true, bind: () => ({ lines: [] }) },
  variable: { bind: (v, s) => ({ lines: [`${v} = ${s}`] }) },
  unpacking: { bind: (v, s) => ({ lines: [`${v}, _ = ${s}, 1`] }) },
  'star-unpacking': { bind: (v, s) => ({ lines: [`_, *rest = [0, ${s}]`, `${v} = rest[0]`] }) },
  fstring: { bind: (v, s, n) => { const t = n(); return { lines: [`${t} = ${s}`, `${v} = f"{${t}}"`] }; } },
  format: { bind: (v, s, n) => { const t = n(); return { lines: [`${t} = ${s}`, `${v} = "{}".format(${t})`] }; } },
  'format-map': { bind: (v, s, n) => { const t = n(); return { lines: [`${t} = ${s}`, `${v} = "{item}".format_map({"item": ${t}})`] }; } },
  percent: { bind: (v, s) => ({ lines: [`${v} = "%s" % (${s},)`] }) },
  concat: { bind: (v, s) => ({ lines: [`${v} = ""`, `${v} += ${s}`] }) },
  join: { bind: (v, s) => ({ lines: [`${v} = "".join(["", ${s}])`] }) },
  'str-methods': { bind: (v, s) => ({ lines: [`${v} = ${s}.lower().strip()`] }) },
  walrus: { bind: (v, s, n) => { const t = n(); return { lines: [`if (${t} := ${s}) is None:`, `    ${t} = ""`, `${v} = ${t}`] }; } },
  helper: { bind: (v, s, n) => { const f = n(); return { top: [`def ${f}(value):`, '    result = value', '    return result'], lines: [`${v} = ${f}(${s})`] }; } },
  'helper-chain': { bind: (v, s, n) => { const f = n(); const g = n(); return { top: [`def ${g}(item):`, '    return "" + item', '', `def ${f}(value, flag=True):`, `    return ${g}(value) if flag else ""`], lines: [`${v} = ${f}(${s})`] }; } },
  'helper-keyword': { bind: (v, s, n) => { const f = n(); return { top: [`def ${f}(prefix="", value=""):`, '    return prefix + value'], lines: [`${v} = ${f}(value=${s})`] }; } },
  'imported-module': { bind: (v, s, n) => { const f = n(); const m = n('lib_'); return { imports: [`from ${m} import ${f}`], modules: { [`${m}.py`]: [`def ${f}(value):`, '    return value'] }, lines: [`${v} = ${f}(${s})`] }; } },
  'module-alias': { bind: (v, s, n) => { const f = n(); const m = n('lib_'); return { imports: [`import ${m} as helpers`], modules: { [`${m}.py`]: [`def ${f}(value):`, '    return str(value)'] }, lines: [`${v} = helpers.${f}(${s})`] }; } },
  'class-method': { bind: (v, s, n) => { const cls = `C${n()}`; const m = n(); return { top: [`class ${cls}:`, '    def __init__(self, value):', '        self.value = value', '', `    def ${m}(self):`, '        return self.value'], lines: [`${v} = ${cls}(${s}).${m}()`] }; } },
  'class-attribute': { bind: (v, s, n) => { const cls = `C${n()}`; return { top: [`class ${cls}:`, '    pass'], lines: [`box = ${cls}()`, 'box.item = ' + s, `${v} = box.item`] }; } },
  'static-method': { bind: (v, s, n) => { const cls = `C${n()}`; const m = n(); return { top: [`class ${cls}:`, '    @staticmethod', `    def ${m}(value):`, '        return value'], lines: [`${v} = ${cls}.${m}(${s})`] }; } },
  dataclass: { bind: (v, s, n) => { const cls = `C${n()}`; return { imports: ['from dataclasses import dataclass'], top: ['@dataclass', `class ${cls}:`, '    item: str'], lines: [`box = ${cls}(item=${s})`, `${v} = box.item`] }; } },
  dict: { bind: (v, s, n) => { const t = n(); return { lines: [`${t} = {"k": ${s}, "other": "x"}`, `${v} = ${t}["k"]`] }; } },
  'dict-update': { bind: (v, s, n) => { const t = n(); return { lines: [`${t} = {}`, `${t}["k"] = ${s}`, `${v} = ${t}.get("k")`] }; } },
  list: { bind: (v, s, n) => { const t = n(); return { lines: [`${t} = []`, `${t}.append(${s})`, `${v} = ${t}[0]`] }; } },
  tuple: { bind: (v, s, n) => { const t = n(); return { lines: [`${t} = ("x", ${s})`, `${v} = ${t}[-1]`] }; } },
  comprehension: { bind: (v, s, n) => { const t = n(); return { lines: [`${t} = [part for part in [${s}]]`, `${v} = ${t}[0]`] }; } },
  'generator-join': { bind: (v, s, n) => { const t = n(); return { lines: [`${t} = ${s}`, `${v} = "".join(ch for ch in ${t})`] }; } },
  loop: { bind: (v, s) => ({ lines: [`${v} = ""`, `for part in ${s}.split(","):`, `    ${v} += part`] }) },
  'loop-items': { bind: (v, s) => ({ lines: [`${v} = ""`, `for key, item in {"k": ${s}}.items():`, `    ${v} = item`] }) },
  conditional: { bind: (v, s, n) => { const t = n(); return { lines: [`${t} = ${s}`, `if ${t}:`, `    ${v} = ${t}`, 'else:', `    ${v} = "alpha"`] }; } },
  ternary: { bind: (v, s, n) => { const t = n(); return { lines: [`${t} = ${s}`, `${v} = ${t} if ${t} else "alpha"`] }; } },
  'or-default': { bind: (v, s) => ({ lines: [`${v} = ${s} or "alpha"`] }) },
  'try-block': { bind: (v, s) => ({ lines: ['try:', `    ${v} = ${s}`, 'except KeyError:', `    ${v} = "alpha"`] }) },
  'global-helper-sink': { sinkIn: 'same-file', bind: (v, s) => ({ lines: [`${v} = ${s}`] }) },
  'module-sink': { sinkIn: 'module', bind: (v, s) => ({ lines: [`${v} = ${s}`] }) },
  'decorated-sink': { sinkIn: 'decorated', bind: (v, s) => ({ lines: [`${v} = ${s}`] }) },
  'method-sink': { sinkIn: 'method', bind: (v, s) => ({ lines: [`${v} = ${s}`] }) },
  // Constructs below were added after the first rounds, to reach further.
  match: { bind: (v, s, n) => { const t = n(); return { lines: [`${t} = ${s}`, `match ${t}:`, '    case "":', `        ${v} = "alpha"`, '    case other:', `        ${v} = other`] }; } },
  lambda: { bind: (v, s, n) => { const f = n(); return { lines: [`${f} = lambda item: item`, `${v} = ${f}(${s})`] }; } },
  closure: { bind: (v, s, n) => { const t = n(); const f = n(); return { lines: [`${t} = ${s}`, `def ${f}():`, `    return ${t}`, `${v} = ${f}()`] }; } },
  'star-args': { bind: (v, s, n) => { const f = n(); return { top: [`def ${f}(*parts):`, '    return parts[0]'], lines: [`${v} = ${f}(${s})`] }; } },
  kwargs: { bind: (v, s, n) => { const f = n(); return { top: [`def ${f}(**options):`, '    return options["item"]'], lines: [`${v} = ${f}(item=${s})`] }; } },
  'tuple-return': { bind: (v, s, n) => { const f = n(); return { top: [`def ${f}(value):`, '    return True, value'], lines: [`ok, ${v} = ${f}(${s})`] }; } },
  property: { bind: (v, s, n) => { const cls = `C${n()}`; return { top: [`class ${cls}:`, '    def __init__(self, raw):', '        self._raw = raw', '', '    @property', '    def item(self):', '        return self._raw'], lines: [`${v} = ${cls}(${s}).item`] }; } },
  inheritance: { bind: (v, s, n) => { const base = `B${n()}`; const cls = `C${n()}`; const m = n(); return { top: [`class ${base}:`, `    def ${m}(self, value):`, '        return value', '', `class ${cls}(${base}):`, '    pass'], lines: [`${v} = ${cls}().${m}(${s})`] }; } },
  namedtuple: { bind: (v, s, n) => { const cls = `C${n()}`; return { imports: ['from collections import namedtuple'], top: [`${cls} = namedtuple("${cls}", ["item"])`], lines: [`${v} = ${cls}(${s}).item`] }; } },
  'global-variable': { bind: (v, s, n) => { const g = n().toUpperCase(); const f = n(); const h = n(); return { top: [`${g} = {}`, `def ${f}(value):`, `    ${g}["k"] = value`, '', `def ${h}():`, `    return ${g}["k"]`], lines: [`${f}(${s})`, `${v} = ${h}()`] }; } },
  'dict-get-default': { bind: (v, s) => ({ lines: [`${v} = {"k": ${s}}.get("k", "alpha")`] }) },
  'list-concat': { bind: (v, s, n) => { const t = n(); return { lines: [`${t} = ["x"] + [${s}]`, `${v} = ${t}[1]`] }; } },
  'sorted-reversed': { bind: (v, s, n) => { const t = n(); return { lines: [`${t} = sorted([${s}])`, `${v} = next(iter(reversed(${t})))`] }; } },
  'split-index': { bind: (v, s) => ({ lines: [`${v} = ${s}.split("|")[0]`] }) },
  slice: { bind: (v, s) => ({ lines: [`${v} = ${s}[:200]`] }) },
  'regex-sub': { bind: (v, s) => ({ imports: ['import re'], lines: [`${v} = re.sub(r"\s+", " ", ${s})`] }) },
  unquote: { bind: (v, s) => ({ imports: ['from urllib.parse import unquote'], lines: [`${v} = unquote(${s})`] }) },
  'json-roundtrip': { bind: (v, s) => ({ imports: ['import json'], lines: [`${v} = json.loads(json.dumps({"k": ${s}}))["k"]`] }) },
  'string-io': { bind: (v, s, n) => { const t = n(); return { imports: ['import io'], lines: [`${t} = io.StringIO()`, `${t}.write(${s})`, `${v} = ${t}.getvalue()`] }; } },
  'template-substitute': { bind: (v, s) => ({ imports: ['from string import Template'], lines: [`${v} = Template("$item").substitute(item=${s})`] }) },
  'while-loop': { bind: (v, s, n) => { const t = n(); return { lines: [`${t} = [${s}]`, `${v} = ""`, `while ${t}:`, `    ${v} += ${t}.pop()`] }; } },
  'with-block': { bind: (v, s) => ({ imports: ['import contextlib'], lines: [`with contextlib.nullcontext(${s}) as handle:`, `    ${v} = handle`] }) },
  'map-builtin': { bind: (v, s, n) => { const t = n(); return { lines: [`${t} = list(map(str.strip, [${s}]))`, `${v} = ${t}[0]`] }; } },
  async: { async: true, bind: (v, s, n) => { const f = n(); return { top: [`async def ${f}(value):`, '    return value'], lines: [`${v} = await ${f}(${s})`] }; } },
};

// ── Composition ─────────────────────────────────────────────────────────────

export function compose(fwId: string, propId: string, classId: string, sinkId: string, protId: string, seed: number): GridCase | null {
  const fw = FRAMEWORKS.find((f) => f.id === fwId)!;
  const flow = PROPAGATIONS[propId];
  const cls = CLASSES.find((c) => c.id === classId)!;
  const variant = cls.sinks.find((s) => s.id === sinkId)!;
  const prot = protId === 'none' ? undefined : cls.protections.find((p) => p.id === protId)!;
  if (variant.respond && !fw[variant.respond]) return null;
  if (prot?.sink && variant !== cls.sinks[0]) return null; // the replacement sink does not depend on the variant
  if (flow.direct && (prot?.guard || prot?.sink)) return null;
  if (flow.async && !fw.canAsync) return null;

  const id = `${fwId}/${propId}/${classId}:${sinkId}/${protId}`;
  let h = seed;
  for (const ch of id) h = (Math.imul(h, 31) + ch.charCodeAt(0)) | 0;
  const rand = seeded(h);
  const n = namer(rand);
  const ctx: SinkCtx = { n, fw };
  const key = n();
  const source = fw.reads[Math.floor(rand() * fw.reads.length)](key);
  const imports: string[] = [];
  const top: string[] = [];
  const modules: Record<string, string> = {};

  let value = n();
  const bound = flow.bind(value, source, n);
  const body = [...bound.lines];
  imports.push(...(bound.imports ?? []));
  if (bound.top) top.push(...bound.top, '');
  for (const [path, lines] of Object.entries(bound.modules ?? {})) modules[path] = lines.join('\n') + '\n';
  if (flow.direct) value = source;
  // A bare parameter source needs a local so guards can reassign it.
  if (prot?.guard) {
    const g = prot.guard(value, ctx);
    imports.push(...(g.imports ?? []));
    top.push(...(g.top ?? []));
    body.push(...g.lines);
  }
  if (prot?.wrap) {
    const w = prot.wrap(value);
    imports.push(...(w.imports ?? []));
    if (flow.direct) value = w.expr;
    else { const next = n(); body.push(`${next} = ${w.expr}`); value = next; }
  }

  const param = flow.sinkIn ? 'payload' : value;
  const sinkOf = prot?.sink ? prot.sink(param, ctx) : variant.make(param, ctx);
  imports.push(...(sinkOf.imports ?? []));
  top.push(...(sinkOf.top ?? []));
  const isResponse = !prot?.sink && variant.respond;
  // A response sink is an expression; inside a helper the helper returns it and the handler sends it.
  if (!flow.sinkIn) {
    body.push(...(isResponse ? fw[variant.respond!]!(sinkOf.lines[0]) : sinkOf.lines));
  } else {
    const fnBody = isResponse ? [`return ${sinkOf.lines[0]}`] : sinkOf.lines.filter((l) => !fw.plain('1').includes(l));
    const f = n();
    let call = `${f}(${value})`;
    if (flow.sinkIn === 'same-file') top.push(`def ${f}(payload):`, ...indent(fnBody));
    if (flow.sinkIn === 'decorated') {
      const d = n();
      imports.push('from functools import wraps');
      top.push(`def ${d}(fn):`, '    @wraps(fn)', '    def inner(*args, **kwargs):', '        return fn(*args, **kwargs)', '    return inner', '', `@${d}`, `def ${f}(payload):`, ...indent(fnBody));
    }
    if (flow.sinkIn === 'method') {
      const c = `C${n()}`;
      top.push(`class ${c}:`, `    def ${f}(self, payload):`, ...indent(fnBody, '        '));
      call = `${c}().${f}(${value})`;
    }
    if (flow.sinkIn === 'module') {
      const m = n('lib_');
      const used = new Set(sinkOf.imports ?? []);
      modules[`${m}.py`] = [...used, '', `def ${f}(payload):`, ...indent(fnBody), ''].join('\n');
      imports.push(`from ${m} import ${f}`);
    }
    body.push(...(isResponse ? fw[variant.respond!]!(call) : [call, ...fw.plain('1')]));
  }

  const isAsync = Boolean(flow.async) || source.includes('await ') || (fw.canAsync && rand() < 0.15);
  if (source.includes('await ') && !fw.canAsync) return null;
  const files = { ...fw.build({ n, imports, top, body, isAsync, key }), ...modules };
  return {
    id,
    dims: { source: fwId, propagation: propId, class: classId, sink: sinkId, protection: protId },
    files,
    expected: fw.hostile && !prot?.effective,
    cwes: cls.cwes,
  };
}

/**
 * Coverage: full product of source x sink x protection (through a variable), full product of propagation x
 * class x protection (from Flask), and every source x propagation and sink x propagation pair at least once.
 */
export function buildGrid(seed = 1): GridCase[] {
  const rand = seeded(seed);
  const pick = <T>(list: T[]): T => list[Math.floor(rand() * list.length)];
  const cases = new Map<string, GridCase>();
  const add = (c: GridCase | null) => { if (c && !cases.has(c.id)) cases.set(c.id, c); return Boolean(c); };
  const sources = FRAMEWORKS.map((f) => f.id);
  const props = Object.keys(PROPAGATIONS);
  const protsOf = (c: VulnClass) => ['none', ...c.protections.map((p) => p.id)];

  for (const cls of CLASSES) {
    // source x class x protection
    for (const source of sources) {
      for (const prot of protsOf(cls)) add(compose(source, 'variable', cls.id, pick(cls.sinks).id, prot, seed) ?? compose(source, 'variable', cls.id, cls.sinks[0].id, prot, seed));
      // source x sink variant
      for (const sink of cls.sinks) add(compose(source, 'variable', cls.id, sink.id, 'none', seed));
    }
    // propagation x class x (unprotected, one effective, one ineffective)
    for (const prop of props) {
      const good = cls.protections.filter((p) => p.effective);
      const bad = cls.protections.filter((p) => !p.effective);
      for (const prot of ['none', pick(good)?.id, pick(bad)?.id]) {
        if (!prot) continue;
        add(compose('flask', prop, cls.id, cls.sinks[0].id, prot, seed)) || add(compose('flask', prop, cls.id, cls.sinks[0].id, 'none', seed));
      }
    }
  }
  // source x propagation, over random classes
  for (const source of sources) {
    for (const prop of props) {
      for (let attempt = 0; attempt < 20; attempt++) {
        const cls = pick(CLASSES);
        if (add(compose(source, prop, cls.id, pick(cls.sinks).id, rand() < 0.75 ? 'none' : pick(protsOf(cls)), seed))) break;
      }
    }
  }
  return [...cases.values(), ...policyCases(seed)];
}
