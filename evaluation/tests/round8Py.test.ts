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
