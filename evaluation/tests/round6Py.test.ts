// Round 6, Python: each rule has the dangerous form and the twins that have to stay silent.
import assert from 'node:assert/strict';
import test from 'node:test';
import { PythonLanguageAdapter } from '../../server/engine/adapters/pythonLanguageAdapter';

type Files = Record<string, string>;
async function hits(files: Files, rule: string): Promise<string[]> {
  const ingested = Object.entries(files).map(([path, content]) => ({ path, content, size: Buffer.byteLength(content, 'utf8') }));
  const { detections } = await new PythonLanguageAdapter().analyze({ files: ingested, mode: 'fullstack' });
  return detections.filter((d) => `${d.ruleId} ${d.cweId}`.includes(rule)).map((d) => `${d.file}:${d.line}:${d.confidence}`);
}
const lineOf = (source: string, marker: string) => source.split('\n').findIndex((l) => l.includes(marker)) + 1;
/** The rule speaks on the marked line of the first file and says nothing about any of the twins. */
async function pair(rule: string, bad: Files, ...safe: Files[]): Promise<void> {
  const [file, source] = Object.entries(bad)[0];
  const found = await hits(bad, rule);
  assert.ok(found.some((h) => h.startsWith(`${file}:${lineOf(source, '# HERE')}:`)), `${rule} missing; found: ${found.join(' ') || 'nothing'}`);
  for (const [i, files] of safe.entries()) assert.deepEqual(await hits(files, rule), [], `twin ${i + 1} of ${rule}`);
}

test('a view may give its request any name', async () => {
  const view = `from django.http import HttpResponse
from django.db import connection

def lookup(incoming):
    city = incoming.POST["city"]
    cur = connection.cursor()
    cur.execute("SELECT * FROM shops WHERE city = '" + city + "'")  # HERE
    return HttpResponse(cur.fetchall())
`;
  await pair('CWE-89', { 'shops/views.py': view }, { 'shops/views.py': view.replace(`city = '" + city + "'")`, `city = %s", [city])`) });
  const typed = `import os
from fastapi import FastAPI, Request
app = FastAPI()

@app.get("/dig")
async def dig(req: Request):
    return os.popen("dig " + req.query_params["host"]).read()  # HERE
`;
  // A class of the project that only happens to end in Request, and an object that has nothing to do with HTTP.
  await pair('CWE-78', { 'main.py': typed }, { 'main.py': 'import os\n\nclass Job:\n    GET = "ls"\n\ndef run(job):\n    return os.popen("ls " + job.folder).read()\n' });
});

const tool = (body: string, args = 'target: str', extra = '') => `import os, shlex, subprocess
from mcp.server.fastmcp import FastMCP, Context
server = FastMCP("netkit")

@server.tool()
def probe(${args}):
    """Look at a host."""
    ${body}

if __name__ == "__main__":
    server.run(${extra})
`;
test('arguments of an MCP tool come from outside', async () => {
  const shell = 'return subprocess.run(f"whois {target}", shell=True, capture_output=True).stdout  # HERE';
  await pair('CWE-78', { 'srv.py': tool(shell) },
    { 'srv.py': tool('return subprocess.run(["whois", "--", target], capture_output=True).stdout') },
    { 'srv.py': tool(shell, 'target: int') },
    { 'srv.py': tool(shell).replace('@server.tool()\n', '') });
  // A calculator that lets nothing but arithmetic through.
  const sum = tool('if not all(c in DIGITS for c in target):\n        return "no"\n    return eval(target)  # HERE').replace('server = ', 'DIGITS = set("0123456789+-*/(). abc")\nserver = ');
  await pair('CWE-94', { 'srv.py': sum }, { 'srv.py': sum.replace(' abc', '') });
  // Started by one user's own client, or open to a network.
  assert.match((await hits({ 'srv.py': tool(shell) }, 'CWE-78'))[0], /Medium$/);
  assert.match((await hits({ 'srv.py': tool(shell, 'target: str', 'transport="sse"') }, 'CWE-78'))[0], /High$/);
  const read = tool('return open(target).read()  # HERE', 'target: str', 'transport="sse"');
  await pair('CWE-22', { 'srv.py': read }, { 'srv.py': tool('return open(os.path.join("/srv/notes", os.path.basename(target))).read()') });
  assert.match((await hits({ 'srv.py': read }, 'CWE-22'))[0], /Medium$/);
  // The same file read and written by one tool is one finding.
  assert.equal((await hits({ 'srv.py': tool('text = open(target).read()\n    open(target, "w").write(text.strip())', 'target: str', 'transport="sse"') }, 'CWE-22')).length, 1);
});

test('an editable cookie is no proof of who is calling', async () => {
  const app = `from flask import Flask, request, render_template, redirect
app = Flask(__name__)

@app.route("/console")
def console():
    kind = request.cookies.get("role")
    if kind == "manager":  # HERE
        return render_template("console.html")
    return redirect("/")
`;
  await pair('PY-COOKIE-IDENTITY', { 'web.py': app },
    { 'web.py': app.replace('"role"', '"theme"').replace('"manager"', '"dark"') },
    { 'web.py': app.replace('request.cookies.get("role")', 'signer.unsign(request.cookies.get("role"))') },
    // Remembering the name for the form.
    { 'web.py': app.replace('"role"', '"username"').replace('kind == "manager"', 'kind') });
});

test('a login that never reads the password', async () => {
  const login = `def authenticate(username, password):  # HERE
    account = STORE.find(username)
    return {"user": account, "token": issue(account)}
`;
  await pair('PY-PASSWORD-IGNORED', { 'auth.py': login },
    { 'auth.py': login.replace('    return', '    if not account.matches(password):\n        return None\n    return') },
    { 'auth.py': 'def authenticate(username, password):\n    return None\n' },
    { 'auth.py': 'def authenticate(request, username=None, password=None):\n    return STORE.find(request.META["REMOTE_USER"])\n' });
});

test('a domain ending without its dot or at sign', async () => {
  const check = `def is_staff(email):
    return email.lower().endswith("corp.example")  # HERE
`;
  await pair('PY-LOOSE-DOMAIN-CHECK', { 'rules.py': check },
    { 'rules.py': check.replace('"corp', '"@corp') }, { 'rules.py': check.replace('"corp', '".corp') },
    { 'rules.py': 'def is_archive(filename):\n    return filename.endswith("tar.gz")\n' });
});

test('one signed-in user for every connection', async () => {
  const app = `from flask import Flask, request
app = Flask(__name__)
current_user = None

@app.post("/enter")
def enter():
    global current_user
    current_user = check(request.form["name"], request.form["pw"])  # HERE
    return "ok"
`;
  await pair('PY-SHARED-LOGIN', { 'web.py': app },
    { 'web.py': app.replace('global current_user', 'from flask import session').replace('    current_user =', '    session["user"] =') },
    // A server on standard input has one client.
    { 'srv.py': 'from mcp.server.fastmcp import FastMCP\nmcp = FastMCP("x")\n_current_user = None\n\n@mcp.tool()\ndef enter(name: str):\n    global _current_user\n    _current_user = find(name)\n    return "ok"\n\nmcp.run()\n' });
});

test('keys of the server in a reply', async () => {
  const app = `import os
from fastapi import FastAPI
app = FastAPI()
PAYMENT_API_KEY = os.environ["PAYMENT_API_KEY"]
PUBLIC_API_KEY = os.environ["PUBLIC_API_KEY"]

@app.get("/status")
def status():
    lines = ["ok"]
    lines.append(f"key: {PAYMENT_API_KEY}")
    return "\\n".join(lines)  # HERE
`;
  await pair('PY-INFO-EXPOSURE', { 'main.py': app },
    { 'main.py': app.replace('{PAYMENT_API_KEY}', '{PUBLIC_API_KEY}') },
    { 'main.py': app.replace('{PAYMENT_API_KEY}', '{bool(PAYMENT_API_KEY)}') },
    { 'main.py': app.replace('{PAYMENT_API_KEY}', '{PAYMENT_API_KEY[:4]}') },
    { 'main.py': app.replace('return "\\n".join(lines)', 'return {"ticket": jwt.encode({"sub": 1}, PAYMENT_API_KEY)}').replace('{PAYMENT_API_KEY}', 'set') });
});

test('Django: a test nobody runs, and an edit view without an owner', async () => {
  const models = `from django.conf import settings
from django.db import models

class Recipe(models.Model):
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    title = models.CharField(max_length=80)

class Unit(models.Model):
    title = models.CharField(max_length=80)
`;
  const view = `from django.contrib.auth.mixins import LoginRequiredMixin, UserPassesTestMixin
from django.views.generic import UpdateView
from .models import Recipe, Unit

class RecipeEdit(LoginRequiredMixin, UpdateView):  # HERE
    model = Recipe
    fields = ["title"]

    def test_func(self):
        return self.get_object().owner == self.request.user
`;
  await pair('PY-BROKEN-ACCESS', { 'kitchen/views.py': view, 'kitchen/models.py': models },
    { 'kitchen/views.py': view.replace('(LoginRequiredMixin, UpdateView)', '(LoginRequiredMixin, UserPassesTestMixin, UpdateView)'), 'kitchen/models.py': models },
    { 'kitchen/views.py': view.replace('(LoginRequiredMixin, UpdateView)', '(OwnerMixin, UpdateView)'), 'kitchen/models.py': models });
  const bare = view.slice(0, view.indexOf('\n    def test_func'));
  await pair('PY-IDOR-BOLA', { 'kitchen/views.py': bare, 'kitchen/models.py': models },
    { 'kitchen/views.py': bare.replace('model = Recipe', 'model = Unit'), 'kitchen/models.py': models },
    { 'kitchen/views.py': `${bare}\n    def get_queryset(self):\n        return Recipe.objects.filter(owner=self.request.user)\n`, 'kitchen/models.py': models },
    { 'kitchen/views.py': bare, 'kitchen/models.py': models, 'kitchen/urls.py': 'from .views import RecipeEdit\nview = staff_member_required(RecipeEdit.as_view())\n' });
});

const SIGNED = `from functools import wraps
from flask import Flask, request, session, abort, redirect, flash
from db import conn
app = Flask(__name__)

def login_required(f):
    @wraps(f)
    def inner(*a, **k):
        if "user_id" not in session:
            abort(401)
        return f(*a, **k)
    return inner

`;
test('a list whose first record alone is checked', async () => {
  const batch = `${SIGNED}@app.post("/files/hide")
@login_required
def hide():
    chosen = request.json["files"]
    head = load(chosen[0])
    if head["owner_id"] != session["user_id"]:
        abort(403)
    marks = ",".join("?" for _ in chosen)
    conn.execute(f"UPDATE files SET hidden=1 WHERE id IN ({marks})", tuple(chosen))  # HERE
    return "ok"
`;
  await pair('PY-IDOR-BOLA', { 'web.py': batch },
    { 'web.py': batch.replace('    head = load(chosen[0])\n    if head["owner_id"] != session["user_id"]:', '    if any(load(c)["owner_id"] != session["user_id"] for c in chosen):') },
    { 'web.py': batch.replace('({marks})", tuple(chosen))', '({marks}) AND owner_id = ?", (*chosen, session["user_id"]))') });
});

test('the client names the organisation', async () => {
  const report = `${SIGNED}@app.get("/invoices.csv")
@login_required
def invoices():
    org_id = request.args.get("org_id") or session["org_id"]  # HERE
    return to_csv(conn.execute("SELECT * FROM invoices WHERE org_id = ?", (org_id,)))
`;
  await pair('PY-IDOR-BOLA', { 'web.py': report },
    { 'web.py': report.replace('    return to_csv', '    if org_id not in session["orgs"]:\n        abort(403)\n    return to_csv') },
    { 'web.py': report.replace('    return to_csv', '    require_member(org_id)\n    return to_csv') },
    { 'web.py': report.replace('request.args.get("org_id") or ', '') });
});

test('the owner is known and nobody is refused because of it', async () => {
  const edit = `${SIGNED}@app.post("/boards/<int:board_id>")
@login_required
def rename(board_id):  # HERE
    board = load(board_id)
    if not board:
        abort(404)
    conn.execute("UPDATE boards SET title=? WHERE id=?", (request.form["title"], board_id))
    log_change(board["owner_id"])
    session["last"] = "rename"
    return "ok"
`;
  await pair('PY-IDOR-BOLA', { 'web.py': edit },
    { 'web.py': edit.replace('if not board:', 'if not board or board["owner_id"] != session["user_id"]:') },
    { 'web.py': edit.replace('@app.post', 'def check_owner(board):\n    if board["owner_id"] != session["user_id"]:\n        abort(403)\n\n@app.post').replace('    conn.execute', '    check_owner(board)\n    conn.execute') });
  const listed = edit.replace('    conn.execute("UPDATE boards SET title=? WHERE id=?", (request.form["title"], board_id))', '    values = [clean_title()]\n    values.append(board_id)\n    conn.execute("UPDATE boards SET title=? WHERE id=?", tuple(values))');
  await pair('PY-IDOR-BOLA', { 'web.py': listed }, { 'web.py': listed.replace('if not board:', 'if not board or board["owner_id"] != session["user_id"]:') });
  // The change sits inside the question, and the refusal in its `else`.
  const inside = edit.replace('    conn.execute(', '    if current_user.admin or board["owner_id"] == current_user.id:\n        conn.execute(').replace('    log_change', '    else:\n        flash("not yours")\n    log_change');
  assert.deepEqual(await hits({ 'web.py': inside }, 'PY-IDOR-BOLA'), []);
});

test('a personal record without any sign-in', async () => {
  const app = `from flask import Flask, jsonify
app = Flask(__name__)

@app.get("/patients/<pid>")
def patient(pid):  # HERE
    row = PATIENTS.get(pid)
    return jsonify(name=row["name"], phone=row["phone"], address=row["address"])
`;
  await pair('PY-IDOR-BOLA', { 'web.py': app },
    { 'web.py': app.replace('phone=row["phone"], address=row["address"]', 'ward=row["ward"]') },
    { 'web.py': app.replace('/patients/<pid>', '/shops/<pid>') },
    { 'web.py': app.replace('    row =', '    if pid != visitor():\n        return "no", 403\n    row =') },
    // Another part of the same application knows who is calling.
    { 'web.py': `import members\n${app}`, 'members.py': `${SIGNED}@app.get("/me")\n@login_required\ndef me():\n    return "ok"\n` });
  // Several small applications in one repository.
  await pair('PY-IDOR-BOLA', { 'web.py': app, 'other/shop.py': `${SIGNED}@app.get("/me")\n@login_required\ndef me():\n    return "ok"\n` });
});

test('reset, join and role: what the form says is not proof', async () => {
  const reset = `${SIGNED}@app.post("/recover")
def recover():
    account = find(request.form["username"])
    conn.execute("UPDATE users SET password_hash=? WHERE id=?", (digest(request.form["new_password"]), account["id"]))  # HERE
    return redirect("/login")
`;
  await pair('PY-RESET-WITHOUT-PROOF', { 'web.py': reset },
    { 'web.py': reset.replace('    conn.execute', '    if not consume_token(account, request.form["token"]):\n        abort(403)\n    conn.execute') },
    { 'web.py': reset.replace('find(request.form["username"])', 'find(session["user_id"])') });
  const join = `${SIGNED}@app.post("/register")
def register():
    team = conn.execute("SELECT id FROM teams WHERE name = ?", (request.form["team"],)).fetchone()
    user = add_user(request.form["email"])
    conn.execute("INSERT INTO memberships (user_id, team_id) VALUES (?, ?)", (user, team["id"]))  # HERE
    return redirect("/login")
`;
  await pair('PY-BROKEN-ACCESS', { 'web.py': join },
    { 'web.py': join.replace('    user = add', '    if not invitation_for(request.form["email"], team):\n        abort(403)\n    user = add') });
  const role = `${SIGNED}@app.post("/invites/accept")
@login_required
def accept():
    wanted = 1
    asked_role = request.form.get("role", "")  # HERE
    invite = load(request.form["invite"])
    role = asked_role if asked_role in {"reader", "admin"} else invite["role"]
    conn.execute("INSERT INTO members (user_id, role) VALUES (?, ?)", (session["user_id"], role))
    return "ok"
`;
  await pair('CWE-863', { 'web.py': role }, { 'web.py': role.replace('{"reader", "admin"}', '{"reader", "writer"}') });
});

test('the price the server knows and the one it is sent', async () => {
  const buy = `${SIGNED}@app.post("/checkout")
@login_required
def checkout():
    item = conn.execute("SELECT * FROM items WHERE id=?", (request.form["item"],)).fetchone()
    price = to_int(request.form.get("price"), default=item["price"])  # HERE
    charge(session["user_id"], price)
    conn.execute("INSERT INTO orders (user_id, paid) VALUES (?, ?)", (session["user_id"], price))
    return "ok"
`;
  await pair('PY-CLIENT-PRICE', { 'web.py': buy }, { 'web.py': buy.replace('to_int(request.form.get("price"), default=item["price"])', 'item["price"]') });
});

test('passwords and keys kept as given', async () => {
  const login = `${SIGNED}@app.post("/login")
def login():
    password = request.form["password"]
    if USERS[request.form["name"]]["password"] == password:  # HERE
        session["user_id"] = request.form["name"]
    return redirect("/")
`;
  await pair('PY-WEAK-HASH', { 'web.py': login },
    { 'web.py': login.replace('USERS[request.form["name"]]["password"] == password', 'verify(USERS[request.form["name"]]["password"], password)') },
    { 'web.py': login.replace('USERS[request.form["name"]]["password"]', 'CONFIG["password"]') });
  const keys = `def add(db, api_key, limit):
    db.execute("INSERT INTO api_keys (api_key, max_calls) VALUES (?, ?)", (api_key, limit))  # HERE
`;
  await pair('CWE-312', { 'keys.py': keys }, { 'keys.py': keys.replace('(api_key, max_calls)', '(key_hash, max_calls)') });
  const salted = `import hashlib
PEPPER_SALT = b"x"

def store(password):
    return hashlib.sha512(password.encode() + PEPPER_SALT).hexdigest()  # HERE
`;
  await pair('CWE-916', { 'pw.py': salted }, { 'pw.py': salted.replace('password.encode()', 'document') }, { 'pw.py': salted.replace('(password)', '(password, salt)').replace('+ PEPPER_SALT', '+ salt') });
});

test('error text, passwords and people in the wrong place', async () => {
  const abort = `from flask import Flask, abort
app = Flask(__name__)

@app.post("/convert")
def convert():
    try:
        return run()
    except Exception as problem:
        abort(500, description=problem)  # HERE
`;
  await pair('CWE-209', { 'web.py': abort }, { 'web.py': abort.replace('description=problem', 'description="Conversion failed"') },
    { 'web.py': abort.replace('        abort', '        raise problem\n        abort') });
  const helper = `from fastapi import HTTPException

async def call(url):
    try:
        return await send(url)
    except Exception as problem:
        raise HTTPException(status_code=502, detail=f"Upstream: {problem}")  # HERE
`;
  await pair('CWE-209', { 'client.py': helper }, { 'client.py': helper.replace('{problem}', 'unreachable') });
  const spelled = `def unlock(blob, passphrase):
    if not fits(blob, passphrase):
        raise ValueError("Wrong passphrase {}".format(passphrase))  # HERE
`;
  await pair('CWE-209', { 'box.py': spelled }, { 'box.py': spelled.replace('.format(passphrase)', '.format(blob.name)') });
  const logged = `import logging
logger = logging.getLogger(__name__)

def screen(people):
    note = "\\n".join(f"{p['name']} {p['email']} {p['phone']}" for p in people)
    logger.info(note)  # HERE
`;
  await pair('CWE-532', { 'screen.py': logged }, { 'screen.py': logged.replace("{p['email']} {p['phone']}", "{p['id']}") }, { 'screen.py': logged.replace('info(note)', 'info(len(note))') });
});

test('a hand-written server: cookie flags, session ids and rows it sends', async () => {
  const server = `import json, sqlite3
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler

class Desk(BaseHTTPRequestHandler):
    def start(self, params):
        if "session_id" in params:
            sid = params["session_id"][0]
        else:
            sid = fresh()
        cookie1 = SimpleCookie()
        cookie1["session_id"] = sid  # HERE
        return cookie1.output()

    def card(self, who):
        found = sqlite3.connect("d").execute("SELECT * FROM users WHERE id=?", (who,)).fetchone()  # ROW
        return json.dumps(found).encode()

    def do_GET(self):
        self.reply(200, self.card(self.path[1:]))
`;
  await pair('CWE-1004', { 'desk.py': server }, { 'desk.py': server.replace('        return cookie1', '        cookie1["session_id"]["httponly"] = True\n        return cookie1') });
  await pair('CWE-384', { 'desk.py': server }, { 'desk.py': server.replace('params["session_id"][0]', 'fresh()') });
  const row = server.replace('  # HERE', '').replace('# ROW', '# HERE');
  await pair('PY-INFO-EXPOSURE CWE-200', { 'desk.py': row }, { 'desk.py': row.replace('SELECT * FROM users', 'SELECT id, name FROM users') });
});

test('settings that are open until somebody closes them', async () => {
  const cors = `import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
app = FastAPI()
ORIGINS = os.getenv("ORIGINS", "*")
app.add_middleware(CORSMiddleware, allow_origins=["*"] if ORIGINS == "*" else ORIGINS.split(","), allow_credentials=True)  # HERE
`;
  await pair('CWE-942', { 'main.py': cors }, { 'main.py': cors.replace('"ORIGINS", "*"', '"ORIGINS", "https://app.example"') }, { 'main.py': cors.replace('allow_credentials=True', 'allow_credentials=False') });
});

test('letters outside ASCII do not hide a file', async () => {
  // The code page of a western Windows, wherever this test runs.
  const before = process.env.PYTHONIOENCODING;
  process.env.PYTHONIOENCODING = 'cp1252:surrogateescape';
  try {
    const app = `from flask import Flask, request
import os
app = Flask(__name__)
TITLE = "Los \u00c1lamos, \u0141\u00f3d\u017a, \u6771\u4eac"

@app.route("/ping")
def ping():
    return os.popen("ping " + request.args["host"]).read()  # HERE
`;
    await pair('CWE-78', { 'web.py': app });
  } finally {
    if (before === undefined) delete process.env.PYTHONIOENCODING; else process.env.PYTHONIOENCODING = before;
  }
});

test('a decorator that only asks whether the login header is there', async () => {
  const guard = `from functools import wraps
from django.http import HttpResponse

def signed_in(view):
    @wraps(view)
    def wrap(request, *args, **kwargs):
        if any(key in request.META for key in ['HTTP_AUTHORIZATION', 'HTTP_ACCESS_TOKEN']):  # HERE
            return view(request, *args, **kwargs)
        return HttpResponse('Unauthorized', status=401)
    return wrap
`;
  await pair('PY-HEADER-PRESENCE-AUTH', { 'shop/guard.py': guard }, { 'shop/guard.py': guard.replace('            return view(', "            if not known(request.META['HTTP_AUTHORIZATION']):\n                return HttpResponse(status=403)\n            return view(") });
});

test('a key written in the source and used to encrypt', async () => {
  const use = (value: string, call: string) => ({ 'app/token.py': `import hashlib, os
from Crypto.Cipher import ARC4
KEY = ${value}  # HERE

def seal(msg):
    return ${call}
` });
  await pair('PY-HARDCODED-SECRET', use("'ayyyyyyy lmaoooo'", 'ARC4.new(KEY).encrypt(msg)'), use("os.environ['KEY']", 'ARC4.new(KEY).encrypt(msg)'), use("'user-preferences'", 'msg[KEY]'));
  await pair('PY-HARDCODED-SECRET', use("b'ayyyyyyyyyyy lmaao'", 'hashlib.sha1(KEY + msg).hexdigest()'));
});

test('a hash of key and message is not a signature', async () => {
  const sign = (digest: string) => ({ 'app/sign.py': `import hashlib, hmac, os
KEY = os.environb[b'KEY']

def sign(msg):
    return ${digest}.hexdigest()  # HERE
` });
  await pair('CWE-327', sign('hashlib.sha1(KEY + msg)'), sign('hmac.new(KEY, msg, hashlib.sha256)'), sign('hashlib.sha256(msg)'), sign('hashlib.sha3_256(KEY + msg)'), sign('hashlib.sha512(KEY + salt)'), sign('hashlib.sha512(KEY * 3)'));
});

test('Django accepts any password', async () => {
  const settings = (value: string) => `INSTALLED_APPS = ['django.contrib.auth']
AUTH_PASSWORD_VALIDATORS = ${value}  # HERE
`;
  await pair('CWE-521', { 'site/settings.py': settings('[]') }, { 'site/settings_dev.py': settings('[]') }, { 'site/settings.py': settings("[{'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator'}]") });
});

test('a folder check in a yes/no function', async () => {
  const remove = (helper: string, check: string) => ({ 'app/main.py': `import os
from fastapi import FastAPI
app = FastAPI()
ROOTS = ['/srv/a', '/srv/b']

def inside(path, root):
    try:
        return ${helper}
    except ValueError:
        return False

@app.delete('/files')
def remove(path: str):
    video = os.path.realpath(path)
    if not ${check}:
        return {'ok': False}
    os.remove(video)  # HERE
    return {'ok': True}
` });
  const contained = 'os.path.commonpath([path, root]) == root';
  await pair('CWE-22', remove('len(path) > len(root)', 'any(inside(video, r) for r in ROOTS)'), remove(contained, 'any(inside(video, r) for r in ROOTS)'), remove(contained, 'inside(video, ROOTS[0])'));
  await pair('CWE-22', remove(contained, 'all([video, ROOTS])'), remove(contained, 'any(inside(video, r) and video != r for r in ROOTS)'));
});

test('a command typed at the prompt of a terminal program', async () => {
  const run = (call: string) => ({ 'app/tool.py': `import subprocess
def run(cmd):
    subprocess.run(${call})  # HERE
def main():
    target = input('Archive: ')
    cmd = ['tar', '-xf', target]
    cmd.extend(['-C', target])
    run(${call.includes('shell') ? "'tar -xf ' + target" : 'cmd'})
main()
` });
  await pair('CWE-78', run('cmd, shell=True'), run('cmd'));
});

test('a token that decides how it is checked', async () => {
  const check = (body: string, name = 'me') => ({ 'app.py': `import json, jwt
from flask import Flask, request, jsonify
from keys import KEYS, SECRET, PUBLIC_PEM, TRUSTED_URLS
app = Flask(__name__)

@app.get('/${name}')
def ${name}():
    token = request.headers['Authorization'][7:]
    header = jwt.get_unverified_header(token)
    ${body.trim().split('\n').join('\n    ')}
    return jsonify(claims)
` });
  const jwk = "key = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(header['jwk']))  # HERE\nclaims = jwt.decode(token, key, algorithms=['RS256'])";
  await pair('CWE-347', check(jwk), check("key = KEYS[header['kid']]  # HERE\nclaims = jwt.decode(token, key, algorithms=['RS256'])"),
    check("if header['jku'] not in TRUSTED_URLS:\n    raise ValueError('key set')\nkey = jwt.PyJWKClient(header['jku']).get_signing_key_from_jwt(token)  # HERE\nclaims = jwt.decode(token, key, algorithms=['RS256'])"));
  await pair('CWE-347', check("claims = jwt.decode(token, PUBLIC_PEM, algorithms=['HS256', 'RS256'])  # HERE"), check("claims = jwt.decode(token, PUBLIC_PEM, algorithms=['RS256'])  # HERE"), check("claims = jwt.decode(token, SECRET, algorithms=['HS256'])  # HERE"));
  const old = "claims = jwt.decode(token, SECRET, algorithms=['HS256'], options={'verify_exp': False})  # HERE";
  await pair('CWE-613', check(old), check(old, 'refresh'), check(old.replace('False', 'True')));
});

test('a hand-written token check that lets unsigned tokens in', async () => {
  const verify = (answer: string) => ({ 'tokens.py': `import base64, hashlib, hmac, json, os
def verify(token):
    h, p, s = token.split('.')
    header = json.loads(base64.urlsafe_b64decode(h))
    alg = header.get('alg', 'HS256').lower()
    if alg == 'none':  # HERE
        payload = json.loads(base64.urlsafe_b64decode(p))
        ${answer}
    want = hmac.new(os.environb[b'KEY'], (h + '.' + p).encode(), hashlib.sha256).digest()
    return json.loads(base64.urlsafe_b64decode(p)) if hmac.compare_digest(want, base64.urlsafe_b64decode(s)) else None
` });
  await pair('CWE-347', verify('return payload'), verify('return None'), verify("raise ValueError('unsigned')"));
});

test('a sign-in route that asks for nothing', async () => {
  const login = (first: string, path = '/api/login/admin') => ({ 'app.py': `from flask import Flask, request, jsonify, abort
from tokens import issue_token, check_password
app = Flask(__name__)

@app.post('${path}')
def login():  # HERE
    ${first}
    return jsonify(token=issue_token(sub='admin', role='admin'))
` });
  await pair('CWE-306', login('role = "admin"'), login("if not check_password(request.json['password']): abort(401)"), login("if app.current_request.json_body['pin'] != PIN: abort(401)"), login('role = "guest"', '/api/login/guest'));
});

test('a page for local callers, known by the name they asked for', async () => {
  const debug = (read: string) => ({ 'app.py': `from flask import Flask, request, jsonify
import os
app = Flask(__name__)

@app.get('/debug')
def debug():
    host = ${read}  # HERE
    if host not in ('127.0.0.1', 'localhost'):
        return jsonify(error='not local'), 403
    return jsonify(pid=os.getpid())
` });
  await pair('CWE-290', debug("request.headers.get('Host', '').split(':')[0]"), debug('request.remote_addr'));
});

test('a record with its owner beside it, and nobody compares', async () => {
  const view = (guard: string, query: string, values = '(int(request.args["id"]),)') => ({ 'app.py': `from flask import Flask, request, jsonify, g
from auth import require_auth, require_admin
from store import db
app = Flask(__name__)

@app.get('/files/view')
@${guard}
def view():
    row = db().execute("${query}", ${values}).fetchone()  # HERE
    return jsonify(name=row[1], content=row[2])
` });
  const byId = 'SELECT id, name, content, owner_id FROM files WHERE id=?';
  await pair('CWE-639', view('require_auth', byId), view('require_admin', byId), view('require_auth', byId.replace('id=?', 'id=? AND owner_id=?'), '(int(request.args["id"]), g.uid)'));
  const log = 'SELECT ts, name, ip FROM events ORDER BY ts DESC';
  await pair('CWE-862', view('require_auth', log, '()'), view('require_admin', log, '()'), view('require_auth', log.replace(', ip', ''), '()'));
});

test('an administrator with a password from the source', async () => {
  const seed = (password: string, role: string) => ({ 'server.py': `import os
from store import cur, hash_password
def init():
    accounts = [
        ("ops", "ops@corp.com", ${password}, "${role}"),  # HERE
        ("elena", "elena@corp.com", "elena123", "user"),
    ]
    for name, email, pw, role in accounts:
        cur.execute("INSERT INTO users(name,email,hash,role) VALUES(?,?,?,?)", (name, email, hash_password(pw), role))
` });
  await pair('CWE-798', seed('"OpsTeam#2024"', 'admin'), seed('os.environ["OPS_PASSWORD"]', 'admin'));
});
