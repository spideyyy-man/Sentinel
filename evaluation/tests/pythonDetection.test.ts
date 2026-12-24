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
