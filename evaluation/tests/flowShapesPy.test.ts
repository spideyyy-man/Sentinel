// Ways in which ordinary Python carries input to a sink. Each shape is found, and its harmless twin (one replacement) is silent.
import assert from 'node:assert/strict';
import test from 'node:test';
import { PythonLanguageAdapter } from '../../server/engine/adapters/pythonLanguageAdapter';

const CMD = 'PY-CMD-INJECTION', FILE = 'PY-PATH-TRAVERSAL', URL = 'PY-SSRF', TPL = 'PY-SSTI', CODE = 'PY-CODE-EXEC', SQL = 'PY-SQL-INJECTION', XSS = 'PY-XSS';
/** Name, rule, source (`# file: x.py` starts another file), then the text the twin replaces and what it puts there. */
type Shape = [name: string, rule: string, source: string, from: string, to: string];

const flask = `import os, subprocess, json, asyncio, sqlite3, requests
from flask import Flask, request, g, current_app, render_template_string
app = Flask(__name__)
db = sqlite3.connect("x")
`;
const view = (body: string, before = '') => `${flask}${before}
@app.route("/x", methods=["POST"])
def x():
    ${body.replace(/\n/g, '\n    ')}
    return "ok"
`;
const django = `import os, subprocess, requests
from django import forms
from django.http import JsonResponse
from django.urls import path, re_path
from django.views import View
from django.views.generic import FormView
`;
const fast = `import os, subprocess, requests, enum
from typing import Annotated, List, Literal, Optional
from fastapi import BackgroundTasks, Body, Depends, FastAPI, Form, Header, Query, Request
from pydantic import BaseModel, Field
app = FastAPI()
`;
const aio = `import os, asyncio, requests
from aiohttp import web
`;
const tornado = `import os, json, requests
import tornado.web
from tornado.escape import json_decode
`;
const HOST = 'request.form["host"]';
const SETTING = 'current_app.config["HOST"]';

const shapes: Shape[] = [
  // ── Flask: containers and text
  ['form to_dict', CMD, view(`d = request.form.to_dict()\nos.system("ping " + d["host"])`), 'request.form.to_dict()', '{"host": "localhost"}'],
  ['format with locals', CMD, view(`host = ${HOST}\nos.system("ping {host}".format(**locals()))`), HOST, SETTING],
  ['locals holds input the text does not name', CMD, view(`note = request.form["note"]\nhost = "a"\nos.system("ping {note}".format(**locals()))`), '{note}', '{host}'],
  ['percent with vars', CODE, view(`expr = request.form["expr"]\neval("%(expr)s + 1" % vars())`), '%(expr)s', '%(__name__)s'],
  ['dict literal, one key of two', URL, view(`job = {"url": request.form["url"], "home": "https://example.org"}\nrequests.get(job["url"])`), 'get(job["url"])', 'get(job["home"])'],
  ['dict call and pop', FILE, view(`job = dict(name=request.form["name"], mode="r")\nopen("/data/" + job.pop("name"), job["mode"])`), 'job.pop("name")', 'job.pop("mode")'],
  ['setdefault', CMD, view(`opts = {}\nopts.setdefault("host", ${HOST})\nos.system("ping " + opts["host"])`), HOST, SETTING],
  ['list built and joined', CMD, view(`cmd = ["ping"]\ncmd += ["-c1", ${HOST}]\nsubprocess.run(" ".join(cmd), shell=True)`), HOST, '"localhost"'],
  ['set and sorted', CMD, view(`hosts = set()\nfor h in request.form.getlist("h"):\n    hosts.add(h)\nos.system("ping " + sorted(hosts)[0])`), 'hosts.add(h)', 'hosts.add(int(h))'],
  ['queue', URL, view(`q = Queue()\nq.put(request.form["url"])\nrequests.get(q.get())`, 'from queue import Queue\n'), 'request.form["url"]', '"https://example.org"'],
  ['dict comprehension', FILE, view(`d = {k: v.strip() for k, v in request.form.items()}\nopen(d["name"])`), 'request.form.items()', '{"name": "a.txt"}.items()'],
  ['getattr', CMD, view(`source = getattr(request, "form")\nos.system("ping " + source["host"])`), 'getattr(request, "form")', 'getattr(current_app, "config")'],
  ['set in try, used in the handler', CMD, view(`try:\n    host = ${HOST}\n    requests.head("https://example.org")\nexcept OSError:\n    os.system("ping " + host)`), HOST, SETTING],
  ['carried by an exception', CMD, view(`try:\n    check()\nexcept BadHost as e:\n    os.system("logger " + str(e))`, `class BadHost(Exception):\n    pass\ndef check():\n    raise BadHost(${HOST})\n`), HOST, '"no host"'],
  ['conditional, checked on one side only', CMD, view(`host = ${HOST}\nif not host.isalnum():\n    print("odd")\nos.system("ping " + host)`), 'print("odd")', 'return "bad"'],
  // ── Flask: functions
  ['star args', CMD, view(`ping(4, ${HOST})`, 'def ping(*a):\n    os.system("ping " + a[1])\n'), 'a[1]', 'str(a[0])'],
  ['form as keywords', FILE, view(`show(**request.form)`, 'def show(name=None, page: str = "1"):\n    open("/data/" + name)\n'), '**request.form', '**SETTINGS'],
  ['list as arguments', CMD, view(`ping(*request.form.getlist("a"))`, 'def ping(host, count):\n    os.system("ping " + host)\n'), 'request.form.getlist("a")', '["localhost", 2]'],
  ['keywords handed on', CMD, view(`outer(host=${HOST}, count="1")`, 'def outer(**k):\n    inner(**k)\ndef inner(host, count):\n    os.system("ping " + host)\n'), '" + host', '" + count'],
  ['generator', CMD, view('for h in hosts():\n    os.system("ping " + h)', 'def hosts():\n    for h in request.form.getlist("h"):\n        yield h.strip()\n'), 'yield h.strip()', 'yield "localhost"'],
  ['yield from', URL, view('for u in urls():\n    requests.get(u)', 'def raw():\n    yield request.form["u"]\ndef urls():\n    yield from raw()\n'), 'yield request.form["u"]', 'yield "https://example.org"'],
  ['context manager function', FILE, view('with target() as name:\n    open(name)', 'from contextlib import contextmanager\n@contextmanager\ndef target():\n    yield request.form["name"]\n'), 'yield request.form["name"]', 'yield "/etc/hostname"'],
  ['context manager class', CMD, view(`with Job(${HOST}) as host:\n    os.system("ping " + host)`, 'class Job:\n    def __init__(self, host):\n        self.host = host\n        self.home = "localhost"\n    def __enter__(self):\n        return self.host\n    def __exit__(self, *a):\n        pass\n'), 'return self.host', 'return self.home'],
  ['decorator that hands over a value', CMD, `${flask}from functools import wraps
def with_host(f):
    @wraps(f)
    def inner(*a, **k):
        return f(${HOST}, *a, **k)
    return inner
@app.route("/x")
@with_host
def x(host):
    os.system("ping " + host)
    return "ok"
`, HOST, SETTING],
  ['decorator with a keyword', TPL, `${flask}def body_arg(f):
    def inner(**k):
        k["body"] = request.get_json()
        return f(**k)
    return inner
@app.route("/x")
@body_arg
def x(body):
    return render_template_string(body["page"])
`, 'request.get_json()', '{"page": "hello"}'],
  ['function passed as a value', CMD, view(`apply(ping, ${HOST})`, 'def ping(h):\n    os.system("ping " + h)\ndef apply(f, value):\n    return f(value)\n'), HOST, SETTING],
  ['thread', CMD, view(`Thread(target=ping, args=(${HOST},)).start()`, 'from threading import Thread\ndef ping(h):\n    os.system("ping " + h)\n'), HOST, SETTING],
  ['thread pool', URL, view(`pool.submit(fetch, request.form["url"], 5)`, 'from concurrent.futures import ThreadPoolExecutor\npool = ThreadPoolExecutor()\ndef fetch(url, t):\n    requests.get(url)\n'), 'request.form["url"]', 'current_app.config["URL"]'],
  ['helper two calls away', CMD, view('job()', `def host_name():\n    return ${HOST}\ndef job():\n    run()\ndef run():\n    os.system("ping " + host_name())\n`), HOST, SETTING],
  ['request passed on', CMD, view('os.system("ping " + host_of(request))', 'def host_of(r):\n    return r.form["host"]\n'), 'return r.form["host"]', 'return "localhost"'],
  ['dispatch table', CMD, view(`ACTIONS["ping"](${HOST})`, 'def ping(h):\n    os.system("ping " + h)\nACTIONS = {"ping": ping}\n'), HOST, SETTING],
  // ── Flask: objects and state
  ['setter then method', CMD, view(`j = Job()\nj.put(${HOST})\nj.go()`, 'class Job:\n    home = "localhost"\n    def put(self, host):\n        self.host = host\n    def go(self):\n        os.system("ping " + self.host)\n'), '" + self.host', '" + self.home'],
  ['object handed to a function', URL, view(`j = Job()\nj.url = request.form["url"]\nj.home = "https://example.org"\nfetch(j)`, 'class Job:\n    pass\ndef fetch(job):\n    requests.get(job.url)\n'), 'job.url', 'job.home'],
  ['object returned', FILE, view('j = make()\nopen(j.name)', 'class Job:\n    pass\ndef make():\n    j = Job()\n    j.name = request.form["name"]\n    j.mode = "r"\n    return j\n'), 'open(j.name)', 'open(j.mode)'],
  ['builder chain', CMD, view(`Cmd().host(${HOST}).run()`, 'class Cmd:\n    def host(self, h):\n        self.h = h\n        return self\n    def run(self):\n        os.system("ping " + self.h)\n'), HOST, SETTING],
  ['sink in the constructor', FILE, view('Report(request.form["name"])', 'class Report:\n    def __init__(self, name):\n        self.text = open("/data/" + name).read()\n'), 'request.form["name"]', '"a.txt"'],
  ['property', CMD, view(`j = Job()\nj.host = ${HOST}\nos.system(j.line)`, 'class Job:\n    @property\n    def line(self):\n        return "ping " + self.host\n'), 'self.host', '"localhost"'],
  ['inherited reader', CMD, `${flask}from flask.views import MethodView
class Base(MethodView):
    def host(self):
        return ${HOST}
class X(Base):
    def post(self):
        os.system("ping " + self.host())
        return "ok"
app.add_url_rule("/x", view_func=X.as_view("x"))
`, HOST, SETTING],
  ['g set before the request', CMD, `${flask}
@app.before_request
def load():
    g.host = request.args.get("host")
    g.home = "localhost"

@app.route("/x")
def x():
    os.system("ping " + g.host)
    return "ok"
`, '" + g.host', '" + g.home'],
  ['method view argument', SQL, `${flask}from flask.views import MethodView
class X(MethodView):
    def get(self, n):
        db.execute("SELECT * FROM t WHERE n='" + n + "'")
        return "ok"
app.add_url_rule("/x/<n>", view_func=X.as_view("x"))
`, 'def get(self, n):', 'def get(self, n):\n        n = int(n)'],
  ['method view, integer in the route', CMD, `${flask}from flask.views import MethodView
class X(MethodView):
    def get(self, n):
        os.system("ping " + n)
view = X.as_view("x")
app.add_url_rule("/x/<string:n>", view_func=view)
`, '<string:n>', '<int:n>'],
  ['restful resource', CMD, `import os
from flask_restful import Api, Resource
api = Api()
class Ping(Resource):
    def get(self, host):
        os.system("ping " + host)
api.add_resource(Ping, "/ping/<host>")
`, '<host>', '<int:host>'],
  ['flask form', URL, `${flask}from flask_wtf import FlaskForm
from wtforms import StringField, IntegerField
class Fetch(FlaskForm):
    url = StringField()
    count = IntegerField()
@app.route("/x", methods=["POST"])
def x():
    form = Fetch()
    if form.validate_on_submit():
        requests.get(form.url.data)
    return "ok"
`, 'form.url.data', 'form.count.data'],
  ['blueprint and service in other files', CMD, `# file: app/services/net.py
import os
class Net:
    def __init__(self, opts):
        self.opts = opts
    def ping(self):
        os.system("ping " + self.opts["host"])
# file: app/views/net.py
from flask import Blueprint, request
from app.services.net import Net
bp = Blueprint("net", __name__)
@bp.post("/ping")
def ping():
    Net(request.get_json()).ping()
    return "ok"
`, 'request.get_json()', '{"host": "localhost"}'],
  ['class method that builds the object', CMD, view(`Job.make(${HOST}).run()`, 'class Job:\n    def __init__(self, h):\n        self.h = h\n    @classmethod\n    def make(cls, h):\n        return cls(h)\n    def run(self):\n        os.system("ping " + self.h)\n'), HOST, SETTING],
  ['attributes set in a loop', CMD, view('Job(request.get_json()).run()', 'class Job:\n    def __init__(self, data):\n        for k, v in data.items():\n            setattr(self, k, v)\n        self.home = "a"\n    def run(self):\n        os.system("ping " + self.h)\n'), 'request.get_json()', '{"h": "localhost"}'],
  ['keywords as attributes', CMD, view('Job(**request.form).run()', 'class Job:\n    home = "a"\n    def __init__(self, **k):\n        self.__dict__.update(k)\n    def run(self):\n        os.system("ping " + self.h)\n'), '**request.form', 'h="localhost"'],
  ['call kept for later', URL, view('url = request.form["url"]\nretry(lambda: requests.get(url))', 'def retry(f):\n    return f()\n'), 'request.form["url"]', 'current_app.config["URL"]'],
  ['conversion that did not raise', CMD, view(`h = ${HOST}\ntry:\n    len(h)\nexcept ValueError:\n    return "bad"\nos.system("ping " + h)`, 'import ipaddress\n'), 'len(h)', 'ipaddress.ip_address(h)'],
  ['one key checked against a list', CMD, view(`d = request.get_json()\nif d["kind"] not in ("a", "b"):\n    return "bad"\nos.system("run " + d["name"])`), 'd["name"]', 'd["kind"]'],
  ['optional list of choices', CMD, view('os.system("run " + text("kind", valid_values=None))', 'def text(name, valid_values=None):\n    v = request.args.get(name)\n    if valid_values is not None and v not in valid_values:\n        raise ValueError(name)\n    return v\n'), 'valid_values=None))', 'valid_values=["a", "b"]))'],
  ['list checked in another case', CMD, view('o = request.args.get("o")\nif o.upper() not in LISTED:\n    return "bad"\nos.system("sort " + o)', 'LISTED = open("a").read()\n'), 'LISTED:', '("ASC", "DESC"):'],
  ['list checked when given', CMD, view('o = request.args.get("o")\nif o and o not in ("a", "b"):\n    print("odd")\nos.system("sort " + o)'), 'print("odd")', 'return "bad"'],
  ['pattern over a longer text', CMD, view('v = request.form["v"]\nif not re.fullmatch(r"v.*", "v" + v):\n    return "bad"\nos.system("fetch " + v)', 'import re\n'), 'r"v.*"', 'r"v[0-9.]+"'],
  ['part a pattern found', CMD, view('m = re.match(r"^(.+)$", request.form["v"])\nos.system("fetch " + m.group())', 'import re\n'), 'r"^(.+)$"', 'r"^([a-z0-9_]+)"'],
  ['type test', CMD, view('d = request.get_json()\nport = d.get("port")\nif type(port) is not str:\n    return "bad"\nos.system("listen " + port)'), 'is not str', 'is not int'],
  ['relative to a folder', FILE, view('p = (ROOT / request.args["f"]).resolve()\ntry:\n    p.exists()\nexcept ValueError:\n    return "bad"\ndata = open(p).read()', 'from pathlib import Path\nROOT = Path("/data").resolve()\n'), 'p.exists()', 'p.relative_to(ROOT)'],
  ['attributes from a dict of known keys', FILE, view('row = db.session.get(Row, 1)\nupdates = {}\nupdates["note"] = request.form["note"]\nfor key, value in updates.items():\n    setattr(row, key, value)\ndata = open(row.note).read()'), 'open(row.note)', 'open(row.path)'],
  ['loop variable used again', CMD, view('for v in request.form.getlist("v"):\n    print(v)\nfor v in request.form.getlist("w"):\n    os.system("run " + v)'), 'request.form.getlist("w")', '["a", "b"]'],
  ['row built from keywords', CMD, view('row = Row(name=request.form["name"])\ndb.session.add(row)\nos.system("run " + str(row.name))', 'class Row(db.Model):\n    id = db.Column(db.Integer, primary_key=True)\n    name = db.Column(db.String(9))\n'), 'row.name', 'row.id'],
  // ── Django
  ['GET dict', CMD, `${django}def ping(request):
    q = request.GET.dict()
    os.system("ping " + q["host"])
urlpatterns = [path("ping", ping)]
`, 'request.GET.dict()', '{"host": "localhost"}'],
  ['cleaned data', CMD, `# file: shop/forms.py
from django import forms
class HostForm(forms.Form):
    host = forms.CharField()
    count = forms.IntegerField()
    kind = forms.ChoiceField(choices=[("a", "a")])
# file: shop/views.py
import os
from .forms import HostForm
def ping(request):
    form = HostForm(request.POST)
    if form.is_valid():
        os.system("ping " + form.cleaned_data["host"])
`, 'cleaned_data["host"]', 'cleaned_data["kind"]'],
  ['cleaned data in a variable', CMD, `${django}class HostForm(forms.Form):
    host = forms.CharField()
    count = forms.IntegerField()
def ping(request):
    form = HostForm(data=request.POST)
    data = form.cleaned_data
    os.system(f"ping {data['host']}")
`, `data['host']`, `data['count']`],
  ['form view', URL, `${django}class LinkForm(forms.Form):
    url = forms.URLField()
    size = forms.IntegerField()
class Link(FormView):
    form_class = LinkForm
    def form_valid(self, form):
        requests.get(form.cleaned_data["url"])
`, '["url"]', '["size"]'],
  ['class based view with kwargs', FILE, `${django}class Doc(View):
    def get(self, request, **kwargs):
        return open("/data/" + self.kwargs["name"])
urlpatterns = [path("doc/<path:name>", Doc.as_view())]
`, '<path:name>', '<int:name>'],
  ['path converter', CMD, `${django}def ping(request, host):
    os.system("ping " + host)
urlpatterns = [path("ping/<str:host>/", ping)]
`, '<str:host>', '<slug:host>'],
  ['pattern in the route', CMD, `${django}def ping(request, host):
    os.system("ping " + host)
urlpatterns = [re_path(r"^ping/(?P<host>.+)/$", ping)]
`, '(?P<host>.+)', '(?P<host>[0-9]+)'],
  ['set in dispatch', CMD, `${django}class Ping(View):
    def dispatch(self, request, *args, **kwargs):
        self.host = request.GET["host"]
        self.home = "localhost"
        return super().dispatch(request, *args, **kwargs)
    def get(self, request):
        os.system("ping " + self.host)
urlpatterns = [path("ping", Ping.as_view())]
`, '" + self.host', '" + self.home'],
  ['serializer', CMD, `import os
from rest_framework import serializers
from rest_framework.views import APIView
class PingSerializer(serializers.Serializer):
    host = serializers.CharField()
    count = serializers.IntegerField()
class Ping(APIView):
    def post(self, request):
        s = PingSerializer(data=request.data)
        s.is_valid(raise_exception=True)
        os.system("ping %s" % s.validated_data["host"])
`, '["host"]', '["count"]'],
  // ── FastAPI
  ['model_dump', CMD, `${fast}class Ping(BaseModel):
    host: str
    count: int
@app.post("/x")
def x(p: Ping):
    d = p.model_dump()
    os.system("ping %s" % d["host"])
`, 'd["host"]', 'd["count"]'],
  ['nested model', URL, `${fast}class Target(BaseModel):
    url: str
    port: int
class Job(BaseModel):
    target: Target
    url: int
@app.post("/x")
def x(job: Job):
    requests.get(job.target.url)
`, 'job.target.url', 'job.target.port'],
  ['list of models', URL, `${fast}class Target(BaseModel):
    url: str
    port: int
@app.post("/x")
def x(targets: List[Target]):
    for t in targets:
        requests.get(t.url)
`, 't.url', 't.port'],
  ['body, form and query', CMD, `${fast}@app.post("/x")
def x(host: str = Form(...), kind: str = Query("a", pattern="^[a-z]+$")):
    os.system("ping " + host)
`, '" + host', '" + kind'],
  ['annotated query', CMD, `${fast}@app.get("/x")
def x(host: Annotated[str, Query()], kind: Literal["a", "b"] = "a"):
    os.system("ping " + host)
`, '" + host', '" + kind'],
  ['request json', CODE, `${fast}@app.post("/x")
async def x(request: Request):
    data = await request.json()
    return eval(data["expr"])
`, 'await request.json()', '{"expr": "1 + 1"}'],
  ['function dependency', CMD, `${fast}def target(host: str = "", n: int = 1):
    return host.strip()
@app.get("/x")
def x(t=Depends(target)):
    os.system("ping " + t)
`, 'return host.strip()', 'return str(n)'],
  ['annotated dependency that yields a dict', CMD, `${fast}async def paging(host: str, limit: int = 10):
    yield {"host": host, "limit": limit}
@app.get("/x")
async def x(p: Annotated[dict, Depends(paging)]):
    os.system(f"ping {p['host']}")
`, `p['host']`, `p['limit']`],
  ['class dependency', FILE, `${fast}class Params:
    def __init__(self, name: str, page: int = 1):
        self.name = name
        self.page = page
@app.get("/x")
def x(p: Params = Depends()):
    open("/data/" + p.name)
`, 'p.name', 'str(p.page)'],
  ['class dependency by name', FILE, `${fast}class Params:
    def __init__(self, name: str, page: int = 1):
        self.name = name
        self.page = page
@app.get("/x")
def x(p=Depends(Params)):
    open("/data/" + p.name)
`, 'p.name', 'str(p.page)'],
  ['dependency that gives a session', CMD, `${fast}def settings(token: str = Header()):
    return token
@app.get("/x")
def x(s: Annotated[str, Depends(settings)]):
    os.system("echo " + s)
`, 'return token', 'return load(token)'],
  ['background task', CMD, `${fast}def ping(host):
    os.system("ping " + host)
@app.post("/x")
def x(tasks: BackgroundTasks, host: str = Body(embed=True)):
    tasks.add_task(ping, host)
`, 'host: str', 'host: int'],
  ['request state', CMD, `${fast}@app.middleware("http")
async def tag(request: Request, call_next):
    request.state.host = request.headers["x-host"]
    return await call_next(request)
@app.get("/x")
def x(request: Request):
    os.system("ping " + request.state.host)
`, 'request.headers["x-host"]', '"localhost"'],
  ['router and service in other files', URL, `# file: api/fetch.py
import requests
async def fetch(job):
    return load(**job.dict())
def load(url, size):
    return requests.get(url)
# file: api/models.py
from pydantic import BaseModel
class Job(BaseModel):
    url: str
    size: int
# file: api/routes.py
from fastapi import APIRouter
from .fetch import fetch
from .models import Job
router = APIRouter()
@router.post("/fetch")
async def run(job: Job):
    return await fetch(job)
`, 'requests.get(url)', 'requests.get(size)'],
  // ── aiohttp and Tornado
  ['aiohttp form', CMD, `${aio}async def ping(request):
    data = await request.post()
    os.system("ping " + data["host"])
app = web.Application()
app.router.add_post("/ping", ping)
`, 'data["host"]', 'str(int(data["host"]))'],
  ['aiohttp class view and gather', URL, `${aio}async def fetch(url):
    return requests.get(url)
class Fetch(web.View):
    async def get(self):
        await asyncio.gather(fetch(self.request.query["url"]), fetch("https://example.org"))
`, 'self.request.query["url"]', '"https://example.org"'],
  ['aiohttp path and awaited helper', FILE, `${aio}async def name_of(request):
    return request.match_info["name"]
async def doc(request):
    name = await asyncio.wait_for(name_of(request), 5)
    return web.Response(body=open(name).read())
`, 'return request.match_info["name"]', 'return "a.txt"'],
  ['aiohttp request state', CMD, `${aio}@web.middleware
async def tag(request, handler):
    request["host"] = request.headers["X-Host"]
    return await handler(request)
async def ping(request):
    os.system("ping " + request["host"])
`, 'request.headers["X-Host"]', '"localhost"'],
  ['tornado argument', CMD, `${tornado}class Ping(tornado.web.RequestHandler):
    def get(self):
        os.system("ping " + self.get_argument("host"))
`, 'self.get_argument("host")', 'self.settings["host"]'],
  ['tornado prepare', CMD, `${tornado}class Ping(tornado.web.RequestHandler):
    def prepare(self):
        self.args = json_decode(self.request.body)
        self.home = "localhost"
    def post(self):
        os.system("ping " + self.args["host"])
`, 'self.args["host"]', 'self.home'],
  ['tornado arguments', FILE, `${tornado}class Doc(tornado.web.RequestHandler):
    def get(self):
        name = self.request.arguments["name"][0].decode()
        open("/data/" + name)
`, 'open("/data/" + name)', 'open("/data/" + os.path.basename(name))'],
  ['tornado url group in another file', URL, `# file: handlers.py
import requests
import tornado.web
from client import fetch
class Fetch(tornado.web.RequestHandler):
    async def get(self, url):
        self.write(await fetch(url))
# file: client.py
import requests
BASE = "https://example.org"
async def fetch(url):
    return requests.get(url).text
`, 'requests.get(url)', 'requests.get(BASE)'],
  // ── A token nobody has verified yet is what the caller wrote
  ['jku of an unverified header', URL, view(`token = request.headers["Authorization"].split()[1]
head = jwt.get_unverified_header(token)
keys = urlopen(head["jku"]).read()`, 'import jwt\nfrom urllib.request import urlopen\n'), 'head["jku"]', 'current_app.config["JWKS"]'],
  ['kid in a path', FILE, view(`kid = jwt.get_unverified_header(request.cookies.get("t")).get("kid")
key = open(f"/keys/{kid}.pem").read()`, 'from jose import jwt\n'), 'open(f"/keys/{kid}.pem").read()', 'KEYS.get(kid)'],
  ['header taken apart by hand', URL, view(`part = request.get_json()["token"].split(".")[0]
head = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
requests.get(head["x5u"])`, 'import base64\n'), 'get(head["x5u"])', 'get("https://example.org/" + str(len(head)))'],
  ['claims read without a signature check', SQL, view(`claims = jwt.decode(request.args["t"], options={"verify_signature": False})
db.execute("SELECT * FROM k WHERE kid = '%s'" % claims["kid"])`, 'import jwt\n'), 'options={"verify_signature": False}', 'app.config["KEY"], algorithms=["HS256"]'],
  ['kid from a bearer credential', CMD, `${fast}from fastapi.security import HTTPBearer
from jose import jwt
bearer = HTTPBearer()
@app.get("/x")
def x(cred=Depends(bearer)):
    kid = jwt.get_unverified_claims(cred.credentials)["kid"]
    os.system("vault read keys/" + kid)
`, 'jwt.get_unverified_claims(cred.credentials)', 'jwt.decode(cred.credentials, KEY, algorithms=["RS256"])'],
  // ── Text sent back as it came is served as HTML
  ['query value returned', XSS, `${flask}@app.route("/x")
def x():
    q = request.args.get("q", "")
    return q.strip()
`, 'return q.strip()', 'return {"q": q.strip()}'],
  ['body returned', XSS, `${flask}@app.route("/x", methods=["POST"])
def x():
    return request.get_data()
`, 'return request.get_data()', 'return request.get_data(), 200, {"Content-Type": "text/plain"}'],
  ['make_response', XSS, `${flask}from flask import escape, make_response
@app.route("/x")
def x():
    return make_response(request.args["q"])
`, 'request.args["q"])', 'escape(request.args["q"]))'],
  ['make_response with a type', XSS, `${flask}from flask import make_response
@app.route("/x")
def x():
    r = make_response(request.args["q"])
    r.mimetype = "text/html"
    return r
`, 'text/html', 'text/plain'],
  ['jsonify instead', XSS, `${flask}from flask import jsonify
@app.route("/x")
def x():
    return request.form["q"]
`, 'return request.form["q"]', 'return jsonify(request.form["q"])'],
  ['HttpResponse', XSS, `${django}from django.http import HttpResponse
def echo(request):
    return HttpResponse(request.GET["q"])
`, 'HttpResponse(request.GET["q"])', 'JsonResponse({"q": request.GET["q"]})'],
  ['HttpResponse with a type', XSS, `${django}from django.http import HttpResponse
def echo(request):
    return HttpResponse(request.body)
`, 'HttpResponse(request.body)', 'HttpResponse(request.body, content_type="text/plain")'],
];

function filesOf(source: string, folder: string): { path: string; content: string; size: number }[] {
  const parts = source.startsWith('# file: ') ? source.split(/^# file: (.+)\n/m).slice(1) : ['app.py', source];
  return parts.flatMap((path, i) => (i % 2 ? [] : [{ path: `${folder}/${path}`, content: parts[i + 1], size: parts[i + 1].length }]));
}
/** All sources in one scan, a folder each: starting Python once per shape takes minutes. */
async function traces(sources: string[]): Promise<string[][]> {
  const files = sources.flatMap((source, i) => filesOf(source, `s${i}`));
  const { detections } = await new PythonLanguageAdapter().analyze({ files, mode: 'fullstack' });
  // A statement put together from text is reported without a trace; that is not what is asked here.
  const traced = detections.filter((d) => /^PY-(?:CMD|SQL|PATH|SSRF|CODE|SSTI|FILE|XSS)/.test(d.ruleId) && !/string formatting/.test(d.title));
  return sources.map((_, i) => traced.filter((d) => d.file.startsWith(`s${i}/`)).map((d) => `${d.ruleId}:${d.file}:${d.line}`));
}

const twins = shapes.map(([, , source, from, to]) => source.split(from).join(to));
const found = traces(shapes.map((s) => s[2]));
const noise = traces(twins);
for (const [i, [name, rule, source]] of shapes.entries()) {
  test(`input is followed: ${name}`, async () => {
    const hits = (await found)[i];
    assert.ok(hits.some((h) => h.startsWith(rule)), `${rule} missing; found: ${hits.join(' ') || 'nothing'}`);
  });
  test(`harmless twin is silent: ${name}`, async () => {
    assert.notEqual(twins[i], source);
    assert.deepEqual((await noise)[i], []);
  });
}
