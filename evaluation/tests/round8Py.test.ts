// Round 8, Python: each cause has the dangerous form and the harmless twins that have to stay silent.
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
/** The rule speaks on the marked line of the first file. */
async function speaks(rule: string, bad: Files): Promise<void> {
  const [file, source] = Object.entries(bad)[0];
  const found = await hits(bad, rule);
  assert.ok(found.some((h) => h.startsWith(`${file}:${lineOf(source, '# HERE')}:`)), `${rule} missing; found: ${found.join(' ') || 'nothing'}\n${source}`);
}
/** ... and says nothing about any of the twins. */
async function pair(rule: string, bad: Files, ...safe: Files[]): Promise<void> {
  await speaks(rule, bad);
  for (const [i, files] of safe.entries()) assert.deepEqual(await hits(files, rule), [], `twin ${i + 1} of ${rule}\n${Object.values(files)[0]}`);
}
/** Swaps a piece of the source, and fails when it is not there. */
const swap = (source: string, from: string, to: string) => {
  assert.ok(source.includes(from), `not in the source: ${from}`);
  return source.split(from).join(to);
};

const letters = (rows: string, more = '') => `from fastapi import APIRouter, Depends, HTTPException
from fastapi.security import APIKeyHeader
router = APIRouter()
scheme = APIKeyHeader(name="Authorization")

def signed_in(key: str = Depends(scheme)):
    account = find_account(key)
    if account is None:
        raise HTTPException(401)
    return account

def own_letters(account=Depends(signed_in)):
    return Letter.objects.filter(account=account)

def all_letters():
    return Letter.objects.all()

@router.get("/letters")
def index(account=Depends(signed_in)):
    return list(Letter.objects.filter(account=account))

@router.post("/letters")
def write(text: str, account=Depends(signed_in)):
    Letter.objects.create(text=text, account=account)

@router.delete("/letters/{letter_id}")
def discard(letter_id: str, ${rows}):
    row = rows.get(uid=letter_id)
    row.delete()  # HERE
${more}`;
test('a dependency that hands out only the caller\'s rows is a check', async () => {
  await pair('PY-BROKEN-ACCESS', { 'letters.py': letters('rows=Depends(all_letters)') },
    { 'letters.py': letters('rows=Depends(own_letters)') });
  for (const rows of ['rows=Depends(own_letters)', 'rows: Annotated[object, Depends(own_letters)]']) assert.deepEqual(await hits({ 'letters.py': letters(rows) }, 'CWE-639'), [], rows);
});

test('opening an account needs no account', async () => {
  const app = (path: string, body: string) => `from flask import Blueprint, request, jsonify
from flask_login import login_required, current_user
bp = Blueprint("a", __name__)

@bp.get("/me")
@login_required
def me():
    return jsonify(name=current_user.name)

@bp.post("/rename")
@login_required
def rename():
    current_user.name = request.json["name"]
    db.session.commit()
    return "", 204

@bp.post("${path}")
def onboard():  # HERE
    ${body}
    db.session.commit()
    return "", 201
`;
  await pair('PY-BROKEN-ACCESS', { 'a.py': app('/shelf', 'db.session.add(Shelf(name=request.json["name"]))') },
    { 'a.py': app('/onboarding', 'db.session.add(User(name=request.json["name"], secret=hash_password(request.json["password"])))') },
    { 'a.py': app('/begin', 'User.objects.create_user(request.json["name"], password=request.json["password"])') });
  await speaks('PY-BROKEN-ACCESS', { 'a.py': app('/admin/people', 'db.session.add(User(name=request.json["name"], secret=hash_password(request.json["password"]), role="admin"))') });
});

test('a resolved path below the root is confined', async () => {
  const app = (refuse: string) => `from pathlib import Path
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
app = FastAPI()
root = Path("/srv/store").resolve()

@app.get("/store/{path:path}")
def fetch(path: str):
    target = (root / path).resolve()
    if ${refuse}:
        raise HTTPException(404)
    return FileResponse(target)  # HERE
`;
  await pair('CWE-22', { 'main.py': app('not target.is_file()') },
    { 'main.py': app('not target.is_file() or root not in target.parents') },
    { 'main.py': app('not (root in target.parents)') });
  await speaks('CWE-22', { 'main.py': swap(app('root not in target.parents'), '(root / path).resolve()', 'root / path') });
});

test('a field that was looked up in a table holds a listed value', async () => {
  const app = (check: string) => `import re
from flask import Flask, request
app = Flask(__name__)

class Job:
    def __init__(self, kind):
        self.kind = kind

def settle(job):
    ${check}

@app.get("/scan")
def scan():
    job = Job(request.args["kind"])
    settle(job)
    return str(re.search(job.kind + ": (.*)", LOG).group(1))  # HERE
`;
  await pair('CWE-1333', { 'app.py': app('job.seen = KINDS[job.kind]') }, { 'app.py': app('job.kind = KINDS[job.kind]') });
});

test('the XML parser of a recent Python limits entities by itself', async () => {
  const code = `import xml.etree.ElementTree as ET
from flask import Flask, request
app = Flask(__name__)

@app.post("/in")
def read():
    return ET.fromstring(request.data).tag  # HERE
`;
  await pair('PY-XXE', { 'app.py': code, Dockerfile: 'FROM python:3.8-slim\n' },
    { 'app.py': code, Dockerfile: 'FROM python:3.12-slim\n' },
    { 'app.py': code, 'pyproject.toml': '[project]\nrequires-python = ">=3.11"\n' });
  const lxml = swap(swap(code, 'import xml.etree.ElementTree as ET', 'from lxml import etree as ET'), 'request.data)', 'request.data, ET.XMLParser(resolve_entities=True))');
  await speaks('PY-XXE', { 'app.py': lxml, Dockerfile: 'FROM python:3.12-slim\n' });
});

test('accounts of a database in memory are no accounts', async () => {
  const code = (path: string) => `import sqlite3
PEOPLE = [
    ("admin", "Winter-2031!", "admin"),
    ("maria", "Spring-2031!", "member"),
]

def connect(path=${path}):
    con = sqlite3.connect(path)
    for name, password, role in PEOPLE:
        con.execute("INSERT INTO users VALUES (?, ?, ?)", (name, hash_pw(password), role))
    return con
`;
  assert.equal((await hits({ 'db.py': code('"shop.db"') }, 'PY-SEEDED-ADMIN')).length, 1);
  assert.deepEqual(await hits({ 'db.py': code('":memory:"') }, 'PY-SEEDED-ADMIN'), []);
});

const shop = (body: string, more = '') => `from flask import Flask, request, jsonify, abort
from flask_login import login_required, current_user
app = Flask(__name__)
${more}
@app.post("/pay")
@login_required
def pay():
    ${body.split('\n').join('\n    ')}
    return "", 204
`;
test('a balance written back without a lock loses updates', async () => {
  const orm = `wallet = Wallet.query.filter_by(user_id=current_user.id).first()
cost = Decimal(request.json["cost"])
if cost <= 0 or wallet.balance < cost:
    abort(400)
wallet.balance = wallet.balance - cost  # HERE
db.session.commit()`;
  await pair('CWE-362', { 'app.py': shop(orm) },
    { 'app.py': shop(swap(orm, '.first()', '.with_for_update().first()')) },
    { 'app.py': shop(swap(orm, 'wallet.balance = wallet.balance - cost', 'wallet.balance = Wallet.balance - cost')) },
    { 'app.py': shop(`with wallet_lock:\n    ${orm.split('\n').join('\n    ')}`) },
    { 'app.py': shop(orm, 'engine = create_engine(URL, isolation_level="SERIALIZABLE")') },
    { 'app.py': shop(swap(orm, 'Wallet.query.filter_by(user_id=current_user.id).first()', 'own_wallet(current_user.id)'), 'def own_wallet(uid):\n    return db.session.execute(select(Wallet).filter_by(user_id=uid).with_for_update()).scalar_one()\n') },
    // A new record, and a plain correction by hand.
    { 'app.py': shop('wallet = Wallet(balance=0)\nwallet.balance = wallet.balance + 10\ndb.session.add(wallet)\ndb.session.commit()') },
    { 'app.py': shop('wallet = Wallet.query.get(1)\nwallet.balance = Decimal(request.json["balance"])\ndb.session.commit()') });
  // Through a local name, with a compound statement, in Django and in SQL.
  for (const body of [
    'wallet = db.session.get(Wallet, 1)\nhad = float(wallet.credits)\nleft = had - 5\nwallet.credits = left  # HERE\ndb.session.commit()',
    'item = get_object_or_404(Item, pk=1)\nif item.stock < 1:\n    abort(409)\nitem.stock -= 1  # HERE\nitem.save()',
    'item = Item.objects.get(\n    pk=1,\n)\nitem.stock = (\n    item.stock - 1\n)  # HERE\nitem.save()'.replace('item.stock = (', 'item.stock = (  # HERE').replace(')  # HERE\nitem.save', ')\nitem.save'),
    'cur.execute("SELECT balance FROM wallets WHERE id = ?", (1,))\nrow = cur.fetchone()\nif row[0] < cost:\n    abort(400)\ncur.execute("UPDATE wallets SET balance = balance - ? WHERE id = ?", (cost, 1))  # HERE\ncon.commit()',
    'had = cur.execute("SELECT balance FROM wallets WHERE id = ?", (1,)).fetchone()[0]\ncur.execute("UPDATE wallets SET balance = ? WHERE id = ?", (had - cost, 1))  # HERE\ncon.commit()',
  ]) await speaks('CWE-362', { 'app.py': shop(body) });
  for (const body of [
    'item = Item.objects.select_for_update().get(pk=1)\nitem.stock -= 1\nitem.save()',
    'item = Item.objects.get(pk=1)\nitem.stock = F("stock") - 1\nitem.save()',
    'cur.execute("SELECT balance FROM wallets WHERE id = ?", (1,))\nrow = cur.fetchone()\nif row[0] < cost:\n    abort(400)\ncur.execute("UPDATE wallets SET balance = balance - ? WHERE id = ? AND balance >= ?", (cost, 1, cost))\ncon.commit()',
    'cur.execute("UPDATE wallets SET balance = balance + ? WHERE id = ?", (cost, 1))\ncon.commit()',
  ]) assert.deepEqual(await hits({ 'app.py': shop(body) }, 'CWE-362'), [], body);
});

test('an amount that is no number passes < and <=', async () => {
  const body = (check: string, parse = 'float(sent)') => `sent = request.json.get("amount")
amount = ${parse}  # HERE
${check}
wallet = Wallet.query.with_for_update().get(1)
wallet.balance = float(wallet.balance) - amount
db.session.commit()`;
  await pair('PY-NAN-AMOUNT', { 'app.py': shop(body('if amount <= 0:\n    abort(400)')) },
    { 'app.py': shop(body('if amount <= 0:\n    abort(400)', 'Decimal(sent)')) },
    { 'app.py': shop(body('if amount <= 0:\n    abort(400)', 'int(sent)')) },
    { 'app.py': shop(body('if not amount > 0:\n    abort(400)')) },
    { 'app.py': shop(body('if not math.isfinite(amount) or amount <= 0:\n    abort(400)')) });
});

test('a login cookie with the bare user name can be written by anybody', async () => {
  const app = (value: string, read = 'who = request.cookies.get("who")\n    if not who:\n        return redirect("/login")\n    return f"Hello {who}"') => `import base64, json
from flask import Flask, request, redirect, make_response, render_template
app = Flask(__name__)
JAR = "who"

@app.post("/login")
def login():
    username = request.form["username"]
    if not check(username, request.form["password"]):
        return "no", 401
    resp = make_response(redirect("/"))
    resp.set_cookie(JAR, ${value})  # HERE
    return resp

@app.get("/home")
def home():
    ${read}
`;
  await pair('PY-COOKIE-IDENTITY', { 'app.py': app('username') },
    { 'app.py': app('signer.sign(username)') },
    { 'app.py': app('new_session(username)') },
    // Only fills in the form.
    { 'app.py': app('username', 'return render_template("start.html", name=request.cookies.get("who"))') },
    { 'app.py': app('username', 'who = signer.unsign(request.cookies.get("who"))\n    if not who:\n        return redirect("/login")\n    return f"Hello {who}"') });
  for (const value of ['f"{username}|token"', 'base64.b64encode(username.encode()).decode()', 'json.dumps({"user": username})']) await speaks('PY-COOKIE-IDENTITY', { 'app.py': app(value) });
});

test('user names and clear passwords in the source', async () => {
  const app = (table: string, test = 'STAFF.get(name) == password') => `from flask import Flask, request
app = Flask(__name__)
STAFF = ${table}  # HERE

@app.post("/login")
def login():
    name, password = request.form["name"], request.form["password"]
    if ${test}:
        return "ok"
    return "no", 401
`;
  const table = '{"ann": "sunflower7", "bob": "tulip99"}';
  await pair('PY-HARDCODED-SECRET', { 'app.py': app(table) },
    { 'app.py': app('{"ann": "$2b$12$abcdefghijklmnopqrstuv", "bob": "$2b$12$zbcdefghijklmnopqrstuv"}') },
    { 'app.py': app(table, 'STAFF.get(name) == request.form["colour"]') },
    { 'app.py': app('load_staff()') });
  await speaks('PY-HARDCODED-SECRET', { 'app.py': app(table, 'name in STAFF and password == STAFF[name]') });
});

const tokens = (config: string, more = '', out = 'return jsonify(ok=True)') => `from flask import Flask, request, jsonify
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt
app = Flask(__name__)
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = ${config}  # HERE
jwt = JWTManager(app)
${more}
@app.post("/login")
def login():
    user = User.query.filter_by(name=request.json["name"]).first()
    if not user or not user.check_password(request.json["password"]):
        return jsonify(error="no"), 401
    if user.is_banned:
        return jsonify(error="banned"), 403
    return jsonify(token=create_access_token(identity=user.id))

@app.post("/logout")
@jwt_required()
def logout():
    ${out}

@app.post("/ban/<int:uid>")
@jwt_required()
def ban(uid):
    require_admin()
    user = User.query.get(uid)
    user.is_banned = True
    db.session.commit()
    return "", 204
`;
test('tokens that never expire outlive sign-out and blocking', async () => {
  const bad = tokens('False');
  await pair('CWE-613', { 'app.py': bad }, { 'app.py': tokens('timedelta(minutes=15)') });
  const at = (part: string) => `app.py:${bad.split('\n').findIndex((l) => l.includes(part)) + 1}:`;
  const found = await hits({ 'app.py': bad }, 'PY-SESSION-NOT-ENDED');
  assert.ok(found.some((h) => h.startsWith(at('def logout'))) && found.some((h) => h.startsWith(at('if user.is_banned'))), found.join(' '));
  const kept = tokens('False', '@jwt.token_in_blocklist_loader\ndef gone(header, payload):\n    return is_gone(payload["jti"])\n', 'revoke(get_jwt()["jti"])\n    return "", 204');
  assert.deepEqual(await hits({ 'app.py': kept }, 'PY-SESSION-NOT-ENDED'), []);
});

test('a hand-written token check that lets "none" through', async () => {
  const code = (inner: string) => `import base64, json
from flask import request, jsonify, g

def check():
    head, body, sig = request.headers["Authorization"].split(".")
    header = json.loads(base64.b64decode(head))
    if header.get("alg", "").lower() == "none":  # HERE
        ${inner}
    else:
        claims = verify(head, body, sig)
    return claims
`;
  await pair('PY-JWT-NONE', { 'auth.py': code('payload = json.loads(base64.b64decode(body))\n        claims = payload') },
    { 'auth.py': code('raise ValueError("unsigned")') },
    { 'auth.py': code('return None') });
});

test('a model serialiser that includes the password hash', async () => {
  const model = (body: string) => `from app.db import db

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String)
    password_hash = db.Column(db.String)

    def to_dict(self, full=False):
${body}
`;
  const flagged = model('        data = {"id": self.id, "name": self.name}\n        if full:\n            data["password_hash"] = self.password_hash  # HERE\n        return data');
  const routes = (reply: string) => `from flask import Blueprint, jsonify
from app.models import User
from app.db import db
bp = Blueprint("u", __name__)

@bp.get("/people")
def people():
    ${reply}
`;
  const app = (m: string, reply: string) => ({ 'app/models.py': m, 'app/db.py': 'from flask_sqlalchemy import SQLAlchemy\ndb = SQLAlchemy()\n', 'app/routes.py': routes(reply) });
  await pair('CWE-200', app(flagged, 'return jsonify([u.to_dict(full=True) for u in User.query.all()])'),
    app(flagged, 'return jsonify([u.to_dict() for u in User.query.all()])'),
    app(flagged, 'return jsonify([u.to_dict(full=False) for u in User.query.all()])'));
  const always = model('        return {"id": self.id, "password_hash": self.password_hash}  # HERE');
  await speaks('CWE-200', app(always, 'return jsonify(User.query.first().to_dict())'));
  await speaks('CWE-200', app(always, 'user = db.session.get(User, 1)\n    out = user.to_dict()\n    return jsonify(out)'));
  const columns = model('        return {c.name: getattr(self, c.name) for c in self.__table__.columns}  # HERE');
  await speaks('CWE-200', app(columns, 'return jsonify([u.to_dict() for u in User.query.all()])'));
  assert.deepEqual(await hits(app(columns.replace('.columns}', '.columns if c.name != "password_hash"}'), 'return jsonify([u.to_dict() for u in User.query.all()])'), 'CWE-200'), []);
});

test('an internal token written into a reply', async () => {
  const app = (key: string, value: string) => `from flask import Flask, jsonify
app = Flask(__name__)

@app.get("/me")
def me():
    data = {
        "name": "Ann",
        "${key}": ${value},  # HERE
    }
    return jsonify(data)
`;
  await pair('PY-INFO-EXPOSURE', { 'app.py': app('internal_token', '"k9Zr41LmQx77Tq"') },
    { 'app.py': app('internal_token', '"your-token-goes-here"') }, { 'app.py': app('api_key', '"sk-****1234abcd"') }, { 'app.py': app('greeting', '"k9Zr41LmQx77Tq"') });
});

test('every key of the JSON body written to a record', async () => {
  const app = (loop: string, load = 'request.get_json() or {}') => `from flask import Flask, request
app = Flask(__name__)

@app.patch("/me")
def change():
    user = db.session.get(User, session["uid"])
    data = ${load}
    for key, value in data.items():
        ${loop}
    db.session.commit()
    return "", 204
`;
  await pair('CWE-915', { 'app.py': app('if hasattr(user, key):\n            setattr(user, key, value)  # HERE') },
    { 'app.py': app('if key in ("name", "bio"):\n            setattr(user, key, value)') },
    { 'app.py': app('if key not in EDITABLE:\n            continue\n        setattr(user, key, value)') },
    { 'app.py': app('setattr(user, key, value)', '{"name": request.json["name"]}') });
  for (const loop of ['setattr(user, key, value)  # HERE', 'if value is not None:\n            setattr(user, key, value)  # HERE']) await speaks('CWE-915', { 'app.py': app(loop, 'request.json') });
});

test('debug mode switched on through the configuration', async () => {
  const app = (line: string, indent = '    ') => `import os
from flask import Flask
SETTINGS = {
    "DEBUG": True,
}

def create_app():
    app = Flask(__name__)
${line.split('\n').map((l) => indent + l).join('\n')}
    return app
`;
  await pair('CWE-489', { 'main.py': app('app.config.update(SECRET=os.environ["S"], DEBUG=True)  # HERE') },
    { 'main.py': app('app.config.update(DEBUG=False)') },
    { 'main.py': app('app.config.update(TESTING=True, DEBUG=True)') },
    { 'main.py': app('if os.getenv("ENV") == "dev":\n    app.config.update(DEBUG=True)') });
  for (const line of ['app.config.from_mapping({"DEBUG": True})  # HERE', 'app.config["DEBUG"] = True  # HERE', 'app.debug = True  # HERE']) await speaks('CWE-489', { 'main.py': app(line) });
  assert.equal((await hits({ 'main.py': app('app.config.from_mapping(SETTINGS)') }, 'CWE-489')).length, 1);
});

test('account records written to the log', async () => {
  const app = (body: string) => `from flask import Flask, request
app = Flask(__name__)
PEOPLE = [{"name": "ann", "password": load("ann")}]

@app.post("/login")
def login():
    for person in PEOPLE:
        ${body}
    return "no", 401
`;
  await pair('CWE-532', { 'app.py': app('print(person)  # HERE') }, { 'app.py': app('print(person["name"])') });
});

test('what a stranger may do in an application where people sign in', async () => {
  const app = (route: string) => `from flask import Flask, request, jsonify, session
app = Flask(__name__)

@app.post("/login")
def login():
    if not check(request.form["name"], request.form["password"]):
        return "no", 401
    session["uid"] = 1
    return "ok"

${route}
`;
  const remove = (guard: string) => `@app.post("/account/delete")
def drop():  # HERE
    ${guard}
    con.execute("DELETE FROM users WHERE id = ?", (request.form["id"],))
    con.commit()
    return "ok"`;
  await pair('CWE-862', { 'app.py': app(remove('con = connect()')) }, { 'app.py': app(remove('if request.form["id"] != session["uid"]:\n        return "no", 403')) });
  const read = (table: string) => `@app.get("/${table}/get")
def fetch():  # HERE
    row = con.execute("SELECT id, owner_id, body FROM ${table} WHERE id = ?", (request.args["id"],)).fetchone()
    return jsonify(row)`;
  await pair('CWE-862', { 'app.py': app(read('notes')) }, { 'app.py': app(read('posts')) });
});

test('the log of the application served without a sign-in', async () => {
  const app = (guard: string) => `from flask import Blueprint, jsonify
from flask_login import login_required
bp = Blueprint("ops", __name__)
LOG_FILE = "/var/log/shop.log"

@bp.get("/people")
@login_required
def people():
    return jsonify([p.name for p in Person.query.all()])

@bp.post("/people")
@login_required
def add():
    db.session.add(Person())
    return "", 201

@bp.get("/logs")${guard}
def logs():  # HERE
    with open(LOG_FILE) as f:
        return jsonify(f.readlines())
`;
  await pair('PY-BROKEN-ACCESS', { 'ops.py': app('') }, { 'ops.py': app('\n@login_required') });
});

test('a row unpacked in the template and printed with |safe', async () => {
  const page = (loop: string) => ({ 'templates/list.html': `<ul>\n{% for ${loop} %}\n<li>{{ message|safe }}</li><!-- # HERE -->\n{% endfor %}\n</ul>\n`, 'app.py': 'from flask import Flask, render_template\napp = Flask(__name__)\n\n@app.get("/")\ndef index():\n    return render_template("list.html", rows=load_rows())\n' });
  await pair('CWE-79', page('id, name, message in rows'), page('category, message in messages'), page('category, message in get_flashed_messages(with_categories=true)'),
    page('x in [1] %}{% endfor %}{% with msgs = get_flashed_messages(with_categories=true) %}{% for category, message in msgs'));
});

test('raw SQL pieces and directory filters built from an argument', async () => {
  const orm = (line: string, sig = 'db, word', more = '') => `from sqlalchemy import select, text, literal_column
from app.models import Product
COLUMNS = {"name", "price"}

def search(${sig}):
    ${more}stmt = select(Product)${line}
    return db.scalars(stmt).all()
`;
  await pair('PY-SQL-INJECTION', { 'q.py': orm('.order_by(text(word))  # HERE') },
    { 'q.py': orm('.order_by(text(word))', 'db, word', 'if word not in COLUMNS:\n        raise ValueError(word)\n    ') },
    { 'q.py': orm('.order_by(text(word))', 'db, word: int') },
    { 'q.py': orm('.where(text("name = :n").bindparams(n=word))') },
    { 'q.py': orm('.order_by(text("price"))') });
  for (const line of ['.where(text(f"kind = \'{word}\'"))  # HERE', '.filter(text("kind = \'" + word + "\'"))  # HERE', '.group_by(literal_column("%s" % word))  # HERE']) await speaks('PY-SQL-INJECTION', { 'q.py': orm(line) });

  const ldap = (filter: string, call = 'self.con.search_s(BASE, ldap.SCOPE_SUBTREE, query)  # HERE') => `import ldap
from ldap.filter import escape_filter_chars, filter_format
BASE = "dc=example,dc=org"

class Directory:
    def has(self, name):
        query = ${filter}
        return ${call}
`;
  await pair('CWE-90', { 'd.py': ldap('"(uid=%s)" % name') },
    { 'd.py': ldap('"(uid=%s)" % escape_filter_chars(name)') },
    { 'd.py': ldap('filter_format("(uid=%s)", [name])') },
    { 'd.py': ldap('"(objectClass=person)"') },
    // The caller looked at it first.
    { 'd.py': ldap('"(uid=%s)" % name'), 'app.py': 'from flask import Flask, request\nfrom d import Directory\napp = Flask(__name__)\n\n@app.get("/has")\ndef page():\n    name = request.args["name"]\n    if not name.isalnum():\n        return "no", 400\n    return str(Directory().has(name))\n' });
  // A caller that only asks the question has checked nothing.
  await speaks('CWE-90', { 'd.py': ldap('"(uid=%s)" % name'), 'app.py': 'from d import Directory\n\ndef create(name, **more):\n    if not Directory().has(name):\n        raise ValueError("unknown")\n    return save(name)\n' });
  for (const [f, c] of [['f"(uid={name})"'], ['self.pattern.replace("%s", name)', 'self.con.search_s(BASE, ldap.SCOPE_SUBTREE, filterstr=query)  # HERE'], ['"(uid={})".format(name)']]) await speaks('CWE-90', { 'd.py': ldap(f, c) });
});

test('an address list compared with a header the caller writes', async () => {
  const app = (read: string, more = '') => `from flask import Flask, request, abort
from werkzeug.middleware.proxy_fix import ProxyFix
app = Flask(__name__)
OFFICE = ["10.1.1.1"]
${more}
@app.post("/hook")
def hook():
    ip = ${read}
    if ip not in OFFICE:
        abort(403)
    return "ok"
`;
  await pair('CWE-290', { 'app.py': app('request.headers.get("X-Forwarded-For", request.remote_addr)  # HERE') },
    { 'app.py': app('request.remote_addr') },
    { 'app.py': swap(app('request.headers.get("X-Forwarded-For")'), 'if ip not in OFFICE:', 'if request.remote_addr not in OFFICE:') },
    { 'app.py': swap(app('request.headers.get("X-Forwarded-For")'), 'if ip not in OFFICE:\n        abort(403)', 'log(ip)') });
  await speaks('CWE-290', { 'app.py': swap(app('request.headers["X-Real-IP"]  # HERE'), 'if ip not in', 'first = ip.split(",")[0].strip()\n    if first not in') });
  await speaks('CWE-290', { 'views.py': 'from django.http import HttpResponseForbidden\n\ndef hook(request):\n    ip = request.META.get("HTTP_X_FORWARDED_FOR")  # HERE\n    if ip != "10.1.1.1":\n        return HttpResponseForbidden()\n    return run()\n' });
});

test('one fast digest for a password, and a wait without an end', async () => {
  const code = (body: string) => `import hashlib, time

class Accounts:
    def digest(self, password):
        ${body}
        return h.hexdigest()
`;
  await pair('CWE-916', { 'a.py': code('h = hashlib.new("sha256")\n        h.update((password + self.password_salt).encode())  # HERE') },
    { 'a.py': code('h = hashlib.sha256()\n        for _ in range(200000):\n            h.update(password.encode())') },
    { 'a.py': code('h = hashlib.sha256()\n        h.update(self.document.encode())') });
  await speaks('CWE-916', { 'a.py': code('h = hashlib.sha512()\n        h.update(password.encode())  # HERE') });
  const wait = (line: string) => `import time

def failed_login(name):
    attempts = count_of(name)
    ${line}
    time.sleep(wait)  # HERE
`;
  await pair('PY-LOGIN-DELAY', { 'a.py': wait('wait = 2 ** attempts') },
    { 'a.py': wait('wait = min(2 ** attempts, 5)') }, { 'a.py': wait('wait = 1') }, { 'a.py': wait('if attempts > 5:\n        raise TooMany()\n    wait = 2 ** attempts') });
});

const desk = (views: string) => ({
  'desk/views.py': `from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, render
from rest_framework import viewsets
from rest_framework.decorators import action, api_view, permission_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from .models import Case, Event, Note, Topic, Visit

def cases_of(user):
    return Case.objects.filter(company__in=user.companies.all())

class CaseViewSet(viewsets.ReadOnlyModelViewSet):
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        return cases_of(self.request.user)

class NoteViewSet(viewsets.ReadOnlyModelViewSet):
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        return Note.objects.filter(case__company__in=self.request.user.companies.all())

class VisitViewSet(viewsets.ReadOnlyModelViewSet):
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        return Visit.objects.filter(company__in=self.request.user.companies.all())

${views}`,
  'desk/models.py': 'from django.db import models\n\nclass Company(models.Model):\n    name = models.TextField()\n' + ['Case', 'Event', 'Visit'].map((m) => `\nclass ${m}(models.Model):\n    company = models.ForeignKey(Company, on_delete=models.CASCADE)\n`).join('') + '\nclass Topic(models.Model):\n    name = models.TextField()\n',
});
test('a record of an organisation looked up by its bare id', async () => {
  const view = (lookup: string, more = '') => desk(`@login_required
def case_page(request, pk):
    case = ${lookup}${more}
    return render(request, "case.html", {"case": case})
`);
  await pair('CWE-639', view('get_object_or_404(Case.objects.select_related("company"), pk=pk)  # HERE'),
    view('get_object_or_404(cases_of(request.user), pk=pk)'),
    view('get_object_or_404(Case, pk=pk, company__in=request.user.companies.all())'),
    view('get_object_or_404(Case, pk=pk)', '\n    if case.company not in request.user.companies.all():\n        raise Http404()'),
    view('get_object_or_404(Case, pk=pk)', '\n    check_case_access(request.user, case)'),
    view('get_object_or_404(Case, pk=pk, is_public=True)'),
    desk(`class CaseFiles(ScopedAPIView):
    def get_case(self, request):
        ref = request.query_params.get("case")
        return get_object_or_404(Case.objects.filter(company__in=self.get_accessible_companies()), uuid=ref)
`),
    desk(`@login_required
def case_page(request, pk):
    firm = request.GET["firm"]
    if not request.user.companies.filter(uuid=firm).exists():
        raise Http404()
    case = Case.objects.filter(pk=pk, visit__uuid=firm).first()
    return render(request, "case.html", {"case": case})
`),
    view('get_object_or_404(Case, pk=pk)', '\n    is_owner = case.owner == request.user\n    if not is_owner and not case.shared:\n        raise Http404()'),
    desk(`def case_read(request, pk):
    case = Case.objects.get(pk=pk)
    if case.owner != request.user:
        raise Http404()
    return case

def visit_read(request, pk):
    visit = Visit.objects.get(pk=pk)
    case_read(request, visit.case_id)
    return visit
`),
    desk(`class CasePage(LoginRequiredMixin, PermissionRequiredMixin, DetailView):
    permission_required = "desk.view_case"

    def get_object(self):
        return get_object_or_404(Case, pk=self.kwargs.get("pk"))
`),
    desk(`@login_required
def home(request):
    return render(request, "home.html")

class Script(TemplateView):
    def get(self, *args, **kwargs):
        case = Case.objects.get(pk=self.kwargs.get("pk"))
        return render(self.request, "script.js", {"case": case})
`),
    // Nothing in the project limits topics to anybody.
    view('get_object_or_404(Topic, pk=pk)'));
  for (const lookup of ['Case.objects.get(pk=pk)  # HERE', 'Case.objects.filter(id=pk).first()  # HERE', 'get_object_or_404(Case, uuid=request.GET["case"])  # HERE']) await speaks('CWE-639', view(lookup));
  await speaks('CWE-639', desk(`class CaseActions(viewsets.ViewSet):
    @action(detail=False, methods=["post"])
    def close_many(self, request):
        for ref in request.data["refs"]:
            case = get_object_or_404(Case, uuid=ref)  # HERE
            case.close()
        return Response()
`));
  const feed = (body: string, permission = 'IsAuthenticated') => desk(`class EventViewSet(viewsets.ReadOnlyModelViewSet):
    permission_classes = [${permission}]

    def get_queryset(self):
        return ${body}
`);
  await pair('CWE-639', feed('Event.objects.select_related("company").all()  # HERE'), feed('Event.objects.filter(company__in=self.request.user.companies.all())'), feed('Event.objects.all()', 'IsAdminUser'), feed('Topic.objects.all()'));
});

test('private notes in an anonymous reply, and records of a visitor without a name', async () => {
  const shared = (rows: string, who = 'AllowAny') => desk(`@api_view(["GET"])
@permission_classes([${who}])
def shared(request, key):
    link = get_object_or_404(Link, key=key)
    return Response({"notes": [
        {"text": note.text, "is_private": note.is_private}
        for note in ${rows}  # HERE
    ]})
`);
  await pair('CWE-200', shared('link.notes.all()'), shared('link.notes.filter(is_private=False)'), shared('link.notes.all() if not note.is_private'), shared('link.notes.all()', 'IsAuthenticated'));
  const send = (guard: string, who = 'request.user.username') => ({ 'mail/views.py': `from django.contrib.auth.decorators import login_required

@login_required
def inbox(request):
    return render(request, "inbox.html")

${guard}def send(request):  # HERE
    Letter.objects.create(sender=${who}, text=request.POST["text"])
    return redirect("/")
` });
  await pair('CWE-306', send(''), send('@login_required\n'), send('', 'request.user'));
});

test('the record names its owner and asks nobody', async () => {
  const app = (reply: string) => `from fastapi import Depends, FastAPI, HTTPException
app = FastAPI()

@app.get("/firms/{firm_id}")
def firm(firm_id: int, db=Depends(get_db)):  # HERE
    row = db.query(Firm).filter(Firm.id == firm_id).first()
    return ${reply}
`;
  await pair('PY-IDOR-BOLA', { 'main.py': app('{"name": row.name, "owner_id": row.owner_id}') }, { 'main.py': app('{"name": row.name}') });
});
