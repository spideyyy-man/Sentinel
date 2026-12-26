// Causes of false alarms: for each one the harmless form stays silent and the nearest dangerous form is still reported.
import assert from 'node:assert/strict';
import test from 'node:test';
import { runScanPipeline } from '../../server/engine/scanOrchestrator';
import type { IngestionResult } from '../../shared/types';

type Files = Record<string, string>;
async function rules(files: Files, rule: RegExp): Promise<string[]> {
  const ingested = Object.entries(files).map(([path, content]) => ({ path, content, size: Buffer.byteLength(content) }));
  const ingestion: IngestionResult = {
    projectName: 'pair', sourceType: 'folder', sourceLabel: 'pair', files: ingested, totalFilesSeen: ingested.length,
    skippedFiles: 0, skippedReasons: [], totalBytes: ingested.reduce((sum, f) => sum + f.size, 0), discoveryDurationMs: 1,
  };
  const scan = await runScanPipeline(ingestion, 'fullstack', { fastMode: true, osvOptions: { offlineMode: true }, onlinePyPiOsvLookup: false });
  return scan.findings.filter((f) => rule.test(f.ruleId ?? '')).map((f) => `${f.ruleId} ${f.primaryFile}:${f.primaryLine}`);
}
/** Name, rule, harmless files, dangerous files. */
type Pair = [string, RegExp, Files, Files];
function pairs(topic: string, list: Pair[]) {
  for (const [name, rule, quiet, loud] of list) {
    test(`${topic}: ${name}`, async () => {
      assert.deepEqual(await rules(quiet, rule), [], 'the harmless form');
      assert.notDeepEqual(await rules(loud, rule), [], 'the dangerous form');
    });
  }
}

// Built here, so that no token stands in the repository.
const part = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
const token = (claims: object) => `${part({ alg: 'HS256', typ: 'JWT' })}.${part({ sub: 'u-81', ...claims })}.${'kR7vQ2mX9pL4'.repeat(3)}`;
const past = 1_500_000_000;
const demo = (guard: string) => `import os\n\ndef install_demo(db):\n    db.add(email="rita@shop.test", password="Vq7-Lamp-Tree")\n\ndef start(db):\n    ${guard}install_demo(db)\n`;

pairs('secrets', [
  ['an expired token', /^SEC-/, { 'src/data.ts': `export const rows = ["${token({ exp: past })}"];\n` }, { 'src/data.ts': `export const rows = ["${token({ exp: 4_000_000_000 })}"];\n` }],
  ['a token without an end', /^SEC-/, { 'src/data.ts': `export const rows = ["${token({ exp: past })}"];\n` }, { 'src/data.ts': `export const rows = ["${token({ iat: past })}"];\n` }],
  ['a constant that holds its own name', /^SEC-/, { 'src/keys.ts': "export const JWT_SECRET = 'JWT_SECRET';\n" }, { 'src/keys.ts': "export const JWT_SECRET = 'orchard-lamp-77';\n" }],
  ['labels of a form', /^SEC-/, { 'src/words.js': "export const es = {\n  email: 'Correo de la cuenta',\n  password: 'Contraseña',\n};\n" }, { 'src/words.js': "export const seed = {\n  email: 'rita@shop.test',\n  password: 'Contraseña',\n};\n" }],
  ['a demo somebody switches on', /^SEC-/, { 'app/seed.py': demo('if os.environ.get("LOAD_DEMO"): ') }, { 'app/seed.py': demo('') }],
]);

const flask = (hook: string, login = 'from flask_login import login_required') => `from flask import Flask, request, abort, redirect\n${login}\napp = Flask(__name__)\n\n${hook}\n@app.route("/notes/drop", methods=["POST"])\n@login_required\ndef drop():\n    db.execute("DELETE FROM notes WHERE id = ?", (request.form["id"],))\n    db.commit()\n    return redirect("/")\n`;
const hook = (test: string) => `@app.before_request\ndef same_site_only():\n    if ${test}:\n        abort(403)\n`;
const quart = (verb: string, config = '') => `from quart import Quart, redirect\nfrom quart_auth import QuartAuth, login_required\napp = Quart(__name__)\n${config}QuartAuth(app)\n\n@app.${verb}("/notes/<int:nid>/drop")\n@login_required\nasync def drop(nid):\n    await db.execute("DELETE FROM notes WHERE id = ?", (nid,))\n    await db.commit()\n    return redirect("/")\n`;
const cors = (answer: string) => `const express = require('express');\nconst cors = require('cors');\nconst session = require('express-session');\nconst app = express();\nconst known = ['https://shop.test'];\napp.use(cors({ credentials: true, origin: function (origin, cb) {\n  if (known.indexOf(origin) !== -1) { cb(null, true); } else { ${answer} }\n} }));\napp.use(session({ secret: process.env.S, cookie: { sameSite: 'none', secure: true } }));\napp.post('/notes', (req, res) => { db.query('INSERT INTO notes (owner, text) VALUES (?, ?)', [req.session.user.id, req.body.text]); res.json({ ok: true }); });\napp.listen(3000);\n`;

pairs('forged requests', [
  ['a hook that refuses other sites', /CSRF/, { 'app.py': flask(hook('request.method not in ("GET", "HEAD") and request.headers.get("Sec-Fetch-Site") == "cross-site"')) }, { 'app.py': flask(hook('request.method == "DELETE" and request.headers.get("Sec-Fetch-Site") == "cross-site"')) }],
  ['a hook that only counts', /CSRF/, { 'app.py': flask(hook('request.headers.get("Sec-Fetch-Site") == "cross-site"')) }, { 'app.py': flask('@app.before_request\ndef count():\n    if request.headers.get("Sec-Fetch-Site") == "cross-site":\n        stats.add(1)\n') }],
  ['the lax login cookie of quart-auth', /CSRF/, { 'app.py': quart('post') }, { 'app.py': quart('post', 'app.config["QUART_AUTH_COOKIE_SAMESITE"] = None\n') }],
  ['a link carries that cookie', /CSRF/, { 'app.py': quart('post') }, { 'app.py': quart('get') }],
  ['an origin callback that ends the request', /CSRF/, { 'server.js': cors("cb(new Error('origin'));") }, { 'server.js': cors('cb(null, false);') }],
]);

const site = (clean: string, view: string, props = "{ rows: await Note.find() }") => ({
  'server.js': `const express = require('express');\nconst escapeHtml = require('escape-html');\nconst app = express();\napp.post('/notes', async (req, res) => {\n  await Note.create({ title: ${clean}, body: escapeHtml(req.body.body) });\n  res.redirect('/');\n});\napp.get('/', async (req, res) => res.render('home', ${props}));\napp.listen(3000);\n`,
  'views/home.ejs': `<main>${view}</main>\n`,
});
const reply = (message: string) => ({
  'server.js': "const express = require('express');\nconst app = express();\nconst user = require('./user');\napp.post('/enter', user.enter);\napp.listen(3000);\n",
  'user.js': `exports.enter = (req, res) => {\n  if (!req.body.name) return res.status(400).send({ message: String(req.body.name) });\n  res.send({ message: ${message} });\n};\n`,
  'public/enter.js': "$.post('enter', { name: 'x' }).done(function (r) {\n  document.getElementById('out').innerHTML = r.message;\n});\n",
});
const back = (answer: string) => ({
  'app.py': `from flask import Flask, render_template, request, url_for\napp = Flask(__name__)\n\n@app.template_global()\ndef way_back(name):\n    return ${answer}\n\n@app.route("/t")\ndef show():\n    name = request.args["name"]\n    return render_template("t.html", name=name)\n`,
  'templates/t.html': '<a href="{{ way_back(name) }}">Back</a>\n',
});

const row = (given: string) => ({ 'templates/list.html': `<button onclick="addRow(${given})">Add</button>\n<script>\nfunction addRow(id, label) {\n  document.getElementById(id).innerHTML = \`<b>${'${label}'}</b>\`;\n}\n</script>\n` });

const EJS = /EJS|RAW-HTML/;
pairs('pages', [
  ['a field encoded before it is stored', EJS, site('escapeHtml(req.body.title)', '<% rows.forEach((n) => { %><b><%- n.title %></b><% }) %>'), site('req.body.title', '<% rows.forEach((n) => { %><b><%- n.title %></b><% }) %>')],
  ['the date the server set', EJS, site('escapeHtml(req.body.title)', '<% rows.forEach((n) => { %><%- n.createdDate %><% }) %>'), site('escapeHtml(req.body.title), createdDate: req.body.createdDate', '<% rows.forEach((n) => { %><%- n.createdDate %><% }) %>')],
  ['a name no route passes', EJS, site('escapeHtml(req.body.title)', '<%- locals.hint %>'), site('escapeHtml(req.body.title)', '<%- locals.hint %>', '{ hint: req.query.hint }')],
  ['a reply of fixed texts', /DOM-XSS/, reply("'Welcome'"), reply('req.body.name')],
  ['an address made by url_for', /TEMPLATE-XSS/, back('url_for("show", name=name)'), back('name')],
  ['a helper called with texts of the page', /RAW-HTML/, row("'list', 'Name'"), row("'list', '{{ hint }}'")],
  ['elements read back as markup', /DOM-XSS/, { 'public/a.js': "parts = [];\nlink = document.createElement('a');\nlink.textContent = song.title;\nparts.push(link.outerHTML);\nbox.innerHTML = parts.join(', ');\n" }, { 'public/a.js': "parts = [];\nparts.push(song.title);\nbox.innerHTML = parts.join(', ');\n" }],
]);

const shop = (helper: string, id = 'item.id') => ({ 'routes/items.js': `const express = require('express');\nconst r = express.Router();\nconst own = (req) => db.prepare('SELECT * FROM shops WHERE owner_id = ?').get(req.user.id) ?? fail(404, 'no shop');\nconst ownItem = (req) => {\n  ${helper}\n};\nr.delete('/items/:itemId', (req, res) => {\n  const item = ownItem(req);\n  db.prepare('DELETE FROM items WHERE id = ?').run(${id});\n  res.status(204).end();\n});\nmodule.exports = r;\n` });
const address = (where: string, values: string) => ({ 'routes/me.js': `const express = require('express');\nconst r = express.Router();\nr.delete('/addresses/:id', (req, res) => {\n  db.prepare('DELETE FROM addresses WHERE ${where}').run(${values});\n  res.status(204).end();\n});\nmodule.exports = r;\n` });
const admins = (model: string) => ({
  'guard.js': `import jwt from 'jsonwebtoken';\nimport ${model} from './model.js';\nexport default async function protect(req, res, next) {\n  const { id } = jwt.verify(req.headers.authorization, process.env.KEY);\n  const found = await ${model}.findById(id);\n  if (!found) return res.status(401).end();\n  req.user = found;\n  next();\n}\n`,
  'staff.js': "import express from 'express';\nimport Teacher from './teacher.js';\nconst router = express.Router();\nrouter.delete('/drop/:id', async (req, res) => {\n  await Teacher.findByIdAndDelete(req.params.id);\n  res.json({ ok: true });\n});\nexport default router;\n",
  'server.js': "import express from 'express';\nimport protect from './guard.js';\nimport staff from './staff.js';\nconst app = express();\napp.use('/api/staff', protect, staff);\napp.listen(3000);\n",
});
const people = (columns: string) => ({
  'src/lib/login.ts': "import bcrypt from 'bcrypt';\nimport db from './db';\nexport const login = (email: string, password: string) => bcrypt.compare(password, (db.prepare('SELECT password_hash FROM users WHERE email = ?').get(email) as any).password_hash);\n",
  'src/pages/api/users/[id].ts': `import db from '../../../lib/db';\nexport default function handler(req, res) {\n  const { id } = req.query;\n  const account = db.prepare(\`SELECT ${columns} FROM users WHERE id = ?\`).get(id);\n  return res.status(200).json(account);\n}\n`,
});
const board = (lookup: string) => ({ 'app.py': `from quart import Quart, jsonify\nfrom quart_auth import current_user, login_required\napp = Quart(__name__)\n\n@app.get("/parts/<int:part_id>")\n@login_required\nasync def show(part_id):\n    board = await Board.get(${lookup})\n    part = await board.parts.filter(id=part_id).get()\n    return jsonify(part)\n` });

const ACCESS = /BOLA|AUTHZ/;
pairs('access', [
  ['a helper that compares the owner', ACCESS, shop("const o = db.prepare('SELECT * FROM items WHERE id = ?').get(req.params.itemId);\n  if (!o || o.owner_id !== req.user.id) fail(404, 'none');\n  return o;"), shop("const o = db.prepare('SELECT * FROM items WHERE id = ?').get(req.params.itemId);\n  if (!o) fail(404, 'none');\n  return o;")],
  ['a helper that searches the shop of the caller', ACCESS, shop("const s = own(req);\n  return db.prepare('SELECT * FROM items WHERE id = ? AND shop_id = ?').get(req.params.itemId, s.id) ?? fail(404, 'none');"), shop("const s = own(req);\n  return db.prepare('SELECT * FROM items WHERE id = ?').get(req.params.itemId) ?? fail(404, 'none');")],
  ['the caller in the condition', ACCESS, address('id = ? AND user_id = ?', 'req.params.id, req.user.id'), address('id = ? AND user_id = ?', 'req.params.id, req.body.user')],
  ['a mounted guard that knows administrators only', ACCESS, admins('Admin'), admins('Person')],
  ['columns of a public profile', ACCESS, people('id, handle, display_name, created_at'), people('id, handle, display_name, email')],
  ['what hangs on the record of the caller', /IDOR/, board('owner_id=current_user.auth_id'), board('id=1')],
]);

const upgrade = (names: string) => `import sqlite3\n\ndef _names(conn):\n    return ${names}\n\ndef _count(conn, table):\n    return conn.execute(f"SELECT COUNT(*) FROM '{table}'").fetchone()[0]\n\ndef sizes(conn):\n    return {t: _count(conn, t) for t in _names(conn)}\n\nSCHEMA = "SELECT name FROM sqlite_master"\n`;
const unused = (caller: string) => `import sqlite3\n\nSCHEMA = "SELECT name FROM sqlite_master"\n\ndef _count(conn, table):\n    return conn.execute(f"SELECT COUNT(*) FROM '{table}'").fetchone()[0]\n${caller}`;
const nest = (field: string, type: string) => ({ 'src/auth.controller.ts': `import { Body, Controller, Post } from '@nestjs/common';\n@Controller('auth')\nexport class AuthController {\n  constructor(private readonly ${field}: ${type}) {}\n  @Post('login')\n  async login(@Body() body: LoginBody) {\n    return this.${field}.execute(body);\n  }\n}\n` });
pairs('queries', [
  ['table names out of the schema', /SQL/, { 'up.py': upgrade('[r[0] for r in conn.execute("SELECT name FROM sqlite_master").fetchall()]') }, { 'up.py': upgrade('[r[0] for r in conn.execute("SELECT title FROM wishes").fetchall()]') }],
  ['a private helper nobody calls', /SQL/, { 'up.py': unused('') }, { 'up.py': unused('\ndef sizes(conn, table):\n    return _count(conn, table)\n') }],
  ['a use case is no database handle', /SQL/, nest('loginUseCase', 'UseCase'), nest('pool', 'Pool')],
]);

const feed = (address: string) => `from flask import Flask, request\nimport requests\nimport xml.etree.ElementTree as ET\napp = Flask(__name__)\n\n@app.route("/charts")\ndef charts():\n    answer = requests.get(${address})\n    root = ET.fromstring(answer.text)\n    return root.tag\n`;
const failing = (work: string) => `from flask import Flask, request, jsonify\nimport jwt\napp = Flask(__name__)\n\n@app.route("/me")\ndef me():\n    try:\n        claims = ${work}\n        return jsonify(claims)\n    except Exception as e:\n        return jsonify({"error": str(e)}), 401\n`;
const parsing = (work: string) => ({ 'server.js': `const express = require('express');\nconst { parse } = require('graphql');\nconst app = express();\napp.post('/q', async (req, res) => {\n  let doc;\n  try { doc = ${work}; } catch (e) { return res.status(400).json({ errors: [{ message: e.message }] }); }\n  res.json(doc.kind);\n});\napp.listen(3000);\n` });
const form = (value: string) => `from flask import Flask, jsonify\napp = Flask(__name__)\n\n@app.route("/login")\ndef login_form():\n    return jsonify({"fields": {"password": ${value}}})\n`;
const wired = (line: string) => ({
  'index.js': `const express = require('express');\nconst app = express();\napp.use(express.json());\nrequire('./routes/home')(app);\n${line}\napp.listen(3000);\n`,
  'routes/home.js': "module.exports = (app) => app.get('/', (req, res) => res.send('hi'));\n",
  'routes/ping.js': "const ping = require('../controllers/ping');\nmodule.exports = (app) => app.post('/ping', ping.run);\n",
  'controllers/ping.js': "const { exec } = require('child_process');\nexports.run = (req, res) => exec('ping ' + req.body.host, (e, out) => res.send(out));\n",
});
const log = (value: string) => ({ 'server.js': `const express = require('express');\nconst app = express();\napp.get('/', (req, res) => {\n  console.log(${value});\n  res.send('ok');\n});\napp.listen(3000);\n` });
pairs('other causes', [
  ['the answer of a service the project chose', /XXE/, { 'app.py': feed('"https://charts.test/top"') }, { 'app.py': feed('request.args["url"]') }],
  ['what the token library says about the token', /INFO-EXPOSURE/, { 'app.py': failing('jwt.decode(request.headers["X-Token"], app.config["KEY"], algorithms=["HS256"])') }, { 'app.py': failing('load_person(jwt.decode(request.headers["X-Token"], app.config["KEY"], algorithms=["HS256"]))') }],
  ['what the parser says about the query', /ERROR-EXPOSURE/, parsing('parse(req.body.query)'), parsing('await store.run(req.body.query)')],
  ['a field described by its type', /INFO-EXPOSURE/, { 'app.py': form('{"type": "string", "required": True}') }, { 'app.py': form('{"type": "string", "value": person.password}') }],
  ['an object joined to a text', /SENSITIVE-LOG/, log("'headers = ' + req.headers"), log("'headers = ' + JSON.stringify(req.headers)")],
  ['a controller nothing loads', /COMMAND|CMD|EXEC/, wired("// require('./routes/ping')(app);"), wired("require('./routes/ping')(app);")],
]);
