import assert from 'node:assert/strict';
import test from 'node:test';
import { PythonLanguageAdapter } from '../../server/engine/adapters/pythonLanguageAdapter';

async function analyze(files: Record<string, string>) {
  const ingested = Object.entries(files).map(([path, content]) => ({ path, content, size: Buffer.byteLength(content, 'utf8') }));
  return new PythonLanguageAdapter().analyze({ files: ingested, mode: 'fullstack' });
}
const lineOf = (source: string, marker: string) => source.split('\n').findIndex((l) => l.includes(marker)) + 1;

const SERVER = `import os, pickle, re, sqlite3, subprocess, traceback, random
import urllib.parse, urllib.request
import lxml.etree
from http.server import BaseHTTPRequestHandler

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path, query = self.path.split('?', 1) if '?' in self.path else (self.path, "")
        params = dict((m.group("k"), urllib.parse.unquote(m.group("v"))) for m in re.finditer(r"(?P<k>\\w+)=(?P<v>[^&]*)", query))
        content = "<html><body>"
        try:
            cursor = sqlite3.connect("db").cursor()
            if "id" in params:
                cursor.execute("SELECT name FROM users WHERE id=" + params["id"])  # sqli
            elif "host" in params:
                content += subprocess.check_output("nslookup " + params["host"], shell=True).decode()  # cmdi
            elif "url" in params:
                program = urllib.request.urlopen(params["url"]).read()  # ssrf
                exec(program)  # code
            elif "file" in params:
                content += open(params["file"]).read()  # traversal
            elif "obj" in params:
                pickle.loads(params["obj"].encode())  # deser
            elif "name" in params:
                content += "<p>%s</p>" % params["name"]
            elif "x" in params:
                lxml.etree.fromstring(content).xpath("/u[n='%s']" % params["x"])  # xpath
            elif "go" in params:
                self.send_response(302)
                self.send_header("Location", params["go"])  # redirect
            elif "fmt" in params:
                content += params["fmt"].format(obj=self)  # fmt
        except Exception:
            content += traceback.format_exc()
        self.wfile.write(content.encode())  # write
`;

test('http.server request data reaches the common sinks', async () => {
  const result = await analyze({ 'server.py': SERVER });
  const hits = new Set(result.detections.map((d) => `${d.cweId}:${d.line}`));
  const expected: [string, string][] = [
    ['CWE-89', '# sqli'], ['CWE-78', '# cmdi'], ['CWE-918', '# ssrf'], ['CWE-94', '# code'], ['CWE-22', '# traversal'],
    ['CWE-502', '# deser'], ['CWE-79', '# write'], ['CWE-643', '# xpath'], ['CWE-601', '# redirect'],
    ['CWE-134', '# fmt'], ['CWE-209', '# write'],
  ];
  const missing = expected.filter(([cwe, marker]) => !hits.has(`${cwe}:${lineOf(SERVER, marker)}`));
  assert.deepEqual(missing, [], `found: ${[...hits].join(' ')}`);
  assert.equal(result.completeness.status, 'executed');
});

const WEAK = `import hashlib, random, requests, sqlite3, jwt
from flask import Flask
app = Flask(__name__)
app.config['SECRET_KEY'] = 'k9f2-aa81-zz10'  # secret1
USERS = [{'name': 'ops', 'password': 'changeme1'}]  # secret2

def new_session_id():
    return str(random.randint(0, 10**9))  # random

def store(password):
    return hashlib.md5(password.encode()).hexdigest()  # hash

def find(name):
    cur = sqlite3.connect('db').cursor()
    cur.execute("SELECT * FROM users WHERE name='%s'" % name)  # sql1
    query = f"DELETE FROM users WHERE name = '{name}'"
    cur.execute(query)  # sql2

def fetch(token):
    requests.get('https://api.example.com', verify=False)  # tls
    return jwt.decode(token, options={"verify_signature": False})  # jwt
`;

test('secrets, weak crypto and string-built SQL are reported without a request flow', async () => {
  const result = await analyze({ 'app.py': WEAK });
  const hits = new Set(result.detections.map((d) => `${d.cweId}:${d.line}`));
  const expected: [string, string][] = [
    ['CWE-798', '# secret1'], ['CWE-798', '# secret2'], ['CWE-330', '# random'], ['CWE-327', '# hash'],
    ['CWE-89', '# sql1'], ['CWE-89', '# sql2'], ['CWE-295', '# tls'], ['CWE-347', '# jwt'],
  ];
  const missing = expected.filter(([cwe, marker]) => !hits.has(`${cwe}:${lineOf(WEAK, marker)}`));
  assert.deepEqual(missing, [], `found: ${[...hits].join(' ')}`);
});

const SAFE = `import hashlib, html, importlib, os, random, secrets, sqlite3, subprocess
from http.server import BaseHTTPRequestHandler
from flask import Flask, jsonify, render_template
app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ['SECRET_KEY']
PASSWORD_FIELD = "password"
LABELS = {"password": "Password", "token": "token"}
TABLE = "users"

def plugin(name):
    return importlib.import_module(name)

def pick(items):
    return random.choice(items)

def checksum(data):
    return hashlib.md5(data).hexdigest()

def session_token():
    return secrets.token_hex(16)

@app.route('/u/<int:uid>')
def user(uid):
    cur = sqlite3.connect('db').cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (1,))
    cur.execute(f"SELECT * FROM {TABLE} WHERE active = ?", (1,))
    marks = ",".join("?" * 3)
    cur.execute("SELECT * FROM users WHERE id IN (%s)" % marks, (1, 2, 3))
    subprocess.run(["ping", "-c", "1", "localhost"], check=True)
    try:
        return render_template(os.environ.get("VIEW", "u.html"), uid=uid)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400

class Page(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_header("Content-Type", "text/html")
        self.wfile.write(("<p>%s</p>" % html.escape(self.path)).encode())
`;

test('ordinary safe code raises nothing and does not read as incomplete', async () => {
  const result = await analyze({ 'app.py': SAFE });
  assert.deepEqual(result.detections.map((d) => `${d.ruleId}:${d.line}`), []);
  assert.equal(result.completeness.status, 'executed', result.completeness.completenessStatement);
});

test('a web framework with no recognized entry points is not a pass', async () => {
  const result = await analyze({ 'main.py': 'import cherrypy\n\nclass Root:\n    def index(self, q):\n        return q\n' });
  assert.equal(result.completeness.status, 'partial');
});

test('aiohttp and WSGI request data is traced', async () => {
  const source = `import os
from aiohttp import web

async def go(request):
    raise web.HTTPFound(request.query['next'])  # redirect

async def run(request):
    data = await request.post()
    os.system('ping ' + data['host'])  # cmdi

def application(environ, start_response):
    os.popen('ls ' + environ.get('QUERY_STRING'))  # wsgi
`;
  const result = await analyze({ 'web.py': source });
  const hits = new Set(result.detections.map((d) => `${d.cweId}:${d.line}`));
  for (const [cwe, marker] of [['CWE-601', '# redirect'], ['CWE-78', '# cmdi'], ['CWE-78', '# wsgi']]) {
    assert.ok(hits.has(`${cwe}:${lineOf(source, marker)}`), `${marker}; found: ${[...hits].join(' ')}`);
  }
});

// ── Engine root causes (docs/why-not-100.md): each pair is a vulnerable form and its safe twin ──

const found = async (files: Record<string, string>, cwe: string) =>
  (await analyze(files)).detections.filter((d) => d.cweId === cwe).map((d) => `${d.file}:${d.line}`);

test('imports resolve from a source root below the repository root; a sink wrapper is reported at its call', async () => {
  const route = 'from fastapi import APIRouter\nfrom tools.run import shell\nrouter = APIRouter()\n\n@router.get("/d")\ndef disk(flags: str = ""):\n    return shell("df " + flags)  # call\n';
  const files = { 'app/api.py': route, 'app/tools/run.py': 'import os\n\ndef shell(cmd):\n    return os.popen(cmd).read()\n' };
  assert.ok((await found(files, 'CWE-78')).includes(`app/api.py:${lineOf(route, '# call')}`));
  const safe = { ...files, 'app/api.py': route.replace('flags: str = ""', 'flags: int = 0').replace('"df " + flags', '"df %d" % flags') };
  assert.ok(!(await found(safe, 'CWE-78')).some((l) => l.startsWith('app/api.py')));
});

test('zipfile keeps members inside the target, tarfile does not', async () => {
  const unpack = (open: string) => `import tarfile\nimport zipfile\n\ndef unpack(path, target):\n    with ${open} as box:\n        box.extractall(target)\n`;
  assert.deepEqual(await found({ 'box.py': unpack('tarfile.open(path)') }, 'CWE-22'), ['box.py:6']);
  assert.deepEqual(await found({ 'box.py': unpack('zipfile.ZipFile(path)') }, 'CWE-22'), []);
});

test('handlers named by an API description receive request data', async () => {
  const spec = 'openapi: 3.0.0\npaths:\n  /file:\n    post:\n      operationId: "files.fetch"\n';
  const code = 'def fetch(body):\n    return open(body.get("name")).read()\n';
  assert.deepEqual(await found({ 'api.yml': spec, 'files.py': code }, 'CWE-22'), ['files.py:2']);
  assert.deepEqual(await found({ 'files.py': code }, 'CWE-22'), []);
});

test('a request body model is attacker data even when its name contains "Request"', async () => {
  const code = 'import pickle\nfrom fastapi import FastAPI\nfrom pydantic import BaseModel\napp = FastAPI()\n\nclass LoadRequest(BaseModel):\n    payload: str\n\n@app.post("/l")\ndef load(data: LoadRequest):\n    pickle.loads(bytes.fromhex(data.payload))\n';
  assert.ok((await found({ 'main.py': code }, 'CWE-502')).length);
});

test('module lambdas carry data, and imports under try are seen', async () => {
  const code = 'import urllib.request\nfrom flask import Flask, request\nFETCH, N = lambda url: urllib.request.urlopen(url), 1\napp = Flask(__name__)\n\n@app.route("/i")\ndef i():\n    return FETCH(request.args["u"]).read()  # call\n';
  assert.ok((await found({ 'app.py': code }, 'CWE-918')).includes(`app.py:${lineOf(code, '# call')}`));
});

test('password hashes in responses and plaintext password checks', async () => {
  const code = 'from flask import Flask, request, jsonify\napp = Flask(__name__)\n\ndef view(u):\n    return {"id": u.id, "password": u.hashed_password}  # leak\n\n@app.route("/u")\ndef u():\n    user = User.query.first()\n    if request.form.get("password") == user.password:  # plain\n        return jsonify(view(user))\n    return "no"\n';
  assert.deepEqual(await found({ 'app.py': code }, 'CWE-200'), [`app.py:${lineOf(code, '# leak')}`]);
  assert.deepEqual(await found({ 'app.py': code }, 'CWE-256'), [`app.py:${lineOf(code, '# plain')}`]);
  const safe = code.replace('"password": u.hashed_password', '"name": u.name').replace('request.form.get("password") == user.password', 'check_password_hash(user.password, request.form.get("password"))');
  assert.deepEqual([...await found({ 'app.py': safe }, 'CWE-200'), ...await found({ 'app.py': safe }, 'CWE-256')], []);
});

test('the client cannot choose its privilege or write any column', async () => {
  const code = 'from fastapi import FastAPI\nfrom pydantic import BaseModel, Extra\napp = FastAPI()\n\nclass New(BaseModel):\n    name: str\n    is_admin: bool = False\n\nclass Patch(BaseModel, extra=Extra.allow):\n    name: str\n\n@app.post("/r")\ndef r(body: New):\n    User(name=body.name, is_admin=body.is_admin)\n\n@app.patch("/p")\ndef p(body: Patch):\n    row = User.query.first()\n    for key, value in body.dict().items():\n        if value:\n            setattr(row, key, value)\n';
  assert.equal((await found({ 'main.py': code }, 'CWE-915')).length, 2);
  assert.equal((await found({ 'main.py': code.replace(', extra=Extra.allow', '').replace(', is_admin=body.is_admin', '') }, 'CWE-915')).length, 0);
});

test('committed fallbacks and module constants', async () => {
  const code = 'import os, jwt\nfrom cryptography.fernet import Fernet\nKEY = "MYSUPERSECRETKEY"\nVERIFY = False\nA = os.getenv("DB_PASSWORD", "password")\nB = os.environ.get("WEB_DEBUG", True)\nC = os.getenv("DB_USERNAME", "admin")\njwt.encode({}, KEY, algorithm="HS256")\njwt.decode(t, k, options={"verify_signature": VERIFY})\n';
  assert.deepEqual((await found({ 'config.py': code }, 'CWE-798')).sort(), ['config.py:3', 'config.py:5']);
  assert.deepEqual(await found({ 'config.py': code }, 'CWE-489'), ['config.py:6']);
  assert.deepEqual(await found({ 'config.py': code }, 'CWE-347'), ['config.py:9']);
});

test('unsigned cookie sessions, operator injection and nested-repetition patterns', async () => {
  const code = 'import base64, json, re\nimport pymongo\nfrom flask import Flask, request\napp = Flask(__name__)\n\n@app.route("/a", methods=["POST"])\ndef a():\n    session = json.loads(base64.b64decode(request.cookies.get("s")))\n    query = request.get_json()\n    users.find(query)\n    re.search(r"^([a-z]*[0-9])*@x$", request.args.get("e"))\n    return "ok"\n';
  for (const cwe of ['CWE-565', 'CWE-943', 'CWE-1333']) assert.equal((await found({ 'app.py': code }, cwe)).length, 1, cwe);
  const safe = code.replace('users.find(query)', 'users.find({"name": str(query.get("name"))})').replace('^([a-z]*[0-9])*@x$', '^([a-z]+\\\\.)*x$').replace('base64.b64decode(request.cookies.get("s"))', 'signer.loads(request.cookies.get("s"))');
  for (const cwe of ['CWE-565', 'CWE-943', 'CWE-1333']) assert.equal((await found({ 'app.py': safe }, cwe)).length, 0, cwe);
});

test('GraphQL deletes without a caller check; read-once records are left alone', async () => {
  const code = 'import graphene\n\nclass Drop(graphene.Mutation):\n    def mutate(self, info, id):\n        Paste.query.filter_by(id=id).delete()\n\nclass Query(graphene.ObjectType):\n    def resolve_burn(self, info, id):\n        row = Paste.query.filter_by(id=id).first()\n        Paste.query.filter_by(id=id).delete()\n        return row\n';
  assert.deepEqual(await found({ 'schema.py': code }, 'CWE-862'), ['schema.py:5']);
});

test('optional scalar parameters are not operator dictionaries; SQL that embeds the password is plaintext', async () => {
  const code = 'from typing import Optional\nimport pymongo\nfrom fastapi import FastAPI\napp = FastAPI()\n\n@app.delete("/u")\ndef u(username: Optional[str] = ""):\n    users.delete_one({"name": username})\n';
  assert.deepEqual(await found({ 'main.py': code }, 'CWE-943'), []);
  const sql = 'def login(c, name, password):\n    return c.execute("SELECT * FROM users WHERE password = \'{}\'".format(password))\n';
  assert.deepEqual(await found({ 'db.py': sql }, 'CWE-256'), ['db.py:2']);
});

test('a record behind a secret link, reached through the caller, or read for whoever asks', async () => {
  const route = (path: string, param: string, body: string) => ({ 'app.py': `from flask import Flask, jsonify, abort\nfrom flask_login import login_required, current_user\napp = Flask(__name__)\n\nclass Letter(db.Model):\n    id = db.Column(db.Integer, primary_key=True)\n    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)\n\n@app.route('/letters/${path}')\n@login_required\ndef letter(${param}):\n    ${body}\n    return jsonify(row.text)\n` });
  const idor = async (files: Record<string, string>) => (await found(files, 'CWE-639')).length > 0;
  assert.equal(await idor(route('<int:letter_id>', 'letter_id', 'row = Letter.query.filter_by(id=letter_id).first()')), true);
  assert.equal(await idor(route('<int:letter_id>', 'letter_id', 'row = current_user.letters.filter_by(id=letter_id).first()')), false);
  assert.equal(await idor(route('<token>', 'token', 'row = Letter.query.filter_by(link=digest(token)).first()')), false);
});

test('a name checked with an empty default is checked', async () => {
  const code = (check: string) => ({ 'app.py': `import re\nfrom flask import Flask, abort\napp = Flask(__name__)\n\ndef folder(name):\n    ${check}\n    return "/srv/boats/" + name\n\n@app.route("/boats/<path:name>")\ndef boat(name):\n    return open(folder(name) + "/log.txt").read()\n` });
  assert.equal((await found(code('print(name)'), 'CWE-22')).length, 1);
  assert.equal((await found(code('if not re.fullmatch(r"[a-z0-9-]+", name or ""):\n        abort(404)'), 'CWE-22')).length, 0);
});
