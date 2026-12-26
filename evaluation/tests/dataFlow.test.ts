/** Data-flow injection rules: each shape that must be reported has a safe twin that must not. */
import assert from 'node:assert/strict';
import test from 'node:test';
import type { IngestedFile } from '../../shared/types';
import { runLayer2AstAnalysis } from '../../server/engine/layer2AstAnalyzer';
import { backtracksExponentially, runLayer3SourceToSink } from '../../server/engine/layer3SourceToSink';
import { scopeDetections } from '../../server/engine/findingScope';
import type { RawDetection } from '../../server/engine/layer1ConfigSecrets';
import { PythonLanguageAdapter } from '../../server/engine/adapters/pythonLanguageAdapter';
import { parsePythonFiles } from '../../server/engine/python/pythonAstParser';
import { judge } from '../grid/python/judge';

const files = (sources: Record<string, string>) =>
  Object.entries(sources).map(([path, content]) => ({ path, content, size: content.length, extension: path.slice(path.lastIndexOf('.')), isBinary: false })) as unknown as IngestedFile[];
const flows = (sources: Record<string, string>, cwe: string) =>
  runLayer3SourceToSink(files(sources), 'fullstack').detections.filter((d) => d.cweId === cwe).length;
const route = (body: string, head = '') => ({ 'src/app.js': `const express = require('express');\nconst app = express();\n${head}\napp.post('/x', async (req, res) => {\n  ${body}\n});` });
const python = async (code: string, cwe: string) =>
  (await judge({ id: 'x', dims: { source: 'x', propagation: 'x', class: 'x', sink: 'x', protection: 'none' }, files: { 'app.py': code }, expected: true, cwes: [cwe] })).ok;

test('only patterns that can split a run exponentially are flagged', () => {
  for (const bad of ['^(a+)+$', '^([a-z0-9]+)*@', '^(([\\-.]|[_]+)?([a-z]+))*@', '(\\w+\\s?)*$', '([a-z]{2,4})+$']) assert.ok(backtracksExponentially(bad), bad);
  for (const good of ['^[a-z]+$', '^([a-z]+\\.)+[a-z]+$', '^\\w+(?:\\s*,\\s*\\w+)*$', '(\\d{3})+$', '(ab|cd)+', '[(a+)+]']) assert.ok(!backtracksExponentially(good), good);
});

test('a backtracking pattern matters when request text reaches it', () => {
  assert.equal(flows(route('res.send(/^([a-z0-9]+)*@x$/.test(req.body.email));'), 'CWE-1333'), 1);
  assert.equal(flows(route('res.send(/^[a-z0-9]+@x$/.test(req.body.email));'), 'CWE-1333'), 0);
  assert.equal(flows(route("res.send(/^([a-z0-9]+)*@x$/.test('a@x'));"), 'CWE-1333'), 0);
});

test('a socket route registered with express-ws receives input', () => {
  const app = (value: string) => ({
    'src/routes.js': `const router = require('express').Router();\nconst db = require('mysql').createConnection({});\nrouter.ws('/ws', (ws) => {\n  ws.on('message', (msg) => {\n    const id = JSON.parse(msg).id;\n    db.query('SELECT * FROM t WHERE id = ' + ${value});\n  });\n});`,
  });
  assert.equal(flows(app('id'), 'CWE-89'), 1);
  assert.equal(flows(app('1'), 'CWE-89'), 0);
});

test('template compilers under any local name, and lodash templates', () => {
  const dot = (arg: string) => route(`res.send(tpl.compile(${arg})());`, "const tpl = require('dot');");
  assert.equal(flows(dot('req.body.text'), 'CWE-95'), 1);
  assert.equal(flows(dot("'{{=it.a}}'"), 'CWE-95'), 0);
  assert.equal(flows(route('res.send(_.template(req.body.text)({}));', "const _ = require('lodash');"), 'CWE-95'), 1);
});

test('a @Redirect handler sends the client to the url it returns', () => {
  const nest = (url: string) => ({ 'src/app.controller.ts': `@Controller()\nclass C {\n  @Get('go')\n  @Redirect()\n  go(@Query('url') url: string) {\n    return { url: ${url} };\n  }\n}` });
  assert.equal(flows(nest('url'), 'CWE-601'), 1);
  assert.equal(flows(nest("'/home'"), 'CWE-601'), 0);
});

test('a Mongo model stays Mongo in a file that also uses a SQL ORM', () => {
  const app = (model: string) => ({
    'src/models/user.js': model,
    'src/login.js': "const { Sequelize } = require('sequelize');\nconst User = require('./models/user');\nmodule.exports = async (req, res) => {\n  const { username } = req.body;\n  res.send(await User.findOne({ username }));\n};",
  });
  assert.equal(flows(app("const mongoose = require('mongoose');\nmodule.exports = mongoose.model('U', {});"), 'CWE-943'), 1);
  assert.equal(flows(app("module.exports = require('../db').define('U', {});"), 'CWE-943'), 0);
});

test('a multipart upload moved under its own name, unless a fixed list limits the type', () => {
  const move = (check: string, name: string) => route(`const f = req.files.doc;\n  ${check}\n  const to = '/srv/up/' + ${name};\n  f.mv(to);`, "const path = require('path');\nconst ALLOWED = ['.png'];");
  assert.equal(flows(move('', 'f.name'), 'CWE-434'), 1);
  assert.equal(flows(move('', "'avatar.png'"), 'CWE-434'), 0);
  assert.equal(flows(move('if (!ALLOWED.includes(path.extname(f.name))) return res.end();', 'f.name'), 'CWE-434'), 0);
});

test('multer server paths are not treated as input', () => {
  assert.equal(flows(route("require('fs').readFileSync(req.files.doc[0].path);"), 'CWE-22'), 0);
});

test('disk storage that keeps the client name, and XML entity expansion through a bare import', () => {
  const rules = (content: string) => runLayer2AstAnalysis(files({ 'src/routes/a.js': content }), 'fullstack').detections.map((d) => d.ruleId);
  const storage = (name: string, filter: string) => `const s = multer.diskStorage({ filename: (req, file, cb) => { const n = ${name}; cb(null, n); } });\nconst u = { storage: s, fileFilter: (req, file, cb) => { ${filter} } };`;
  assert.ok(rules(storage('file.originalname', 'cb(null, true);')).includes('BE-UNRESTRICTED-UPLOAD'));
  assert.ok(!rules(storage('crypto.randomUUID()', 'cb(null, true);')).includes('BE-UNRESTRICTED-UPLOAD'));
  assert.ok(!rules(storage('file.originalname', "if (!ok(file)) return cb(new Error('type')); cb(null, true);")).includes('BE-UNRESTRICTED-UPLOAD'));
  assert.ok(rules("import { parseXml } from 'libxmljs';\nexport const f = (xml) => parseXml(xml, { noent: true });").includes('BE-XXE'));
});

test('one unparseable line does not hide a Python file, and a broken file is still reported broken', async () => {
  const [py2, broken] = (await parsePythonFiles(files({ 'a.py': 'import os\ndef f(x):\n    print "x", x\n    os.system(x)\n', 'b.py': 'def broken(:\n    pass\n' }))).parsedFiles;
  assert.ok(py2.ok && py2.recovered);
  assert.equal(broken.ok, false);
});

test('Python: Tornado URL groups, flask-restx payload and a redirect target kept in the session', async () => {
  const tornado = (path: string) => `import tornado.web\nclass H(tornado.web.RequestHandler):\n    def get(self, name):\n        self.write(open(${path}).read())\n`;
  assert.ok(await python(tornado("'/srv/' + name"), 'CWE-22'));
  assert.ok(!(await python(tornado("'/srv/index.html'"), 'CWE-22')));
  const restx = (url: string) => `import requests\nfrom flask_restx import Resource\nfrom app import api\nclass R(Resource):\n    def post(self):\n        data = api.payload\n        requests.get(${url})\n`;
  assert.ok(await python(restx("data['picture_url']"), 'CWE-918'));
  assert.ok(!(await python(restx("'https://example.com/'"), 'CWE-918')));
  const login = (stored: string) => `from django.shortcuts import redirect\ndef login(request):\n    if request.method == 'GET':\n        request.session['next'] = ${stored}\n    return redirect(request.session.pop('next', '/'))\n`;
  assert.ok(await python(login("request.GET.get('next')"), 'CWE-601'));
  assert.ok(!(await python(login("'/home'"), 'CWE-601')));
});

test('a match that takes anything keeps the input; a digit match does not', () => {
  const app = (pattern: string) => route(`const item = req.body.text;\n  const m = item.match(${pattern});\n  exec('identify ' + m[1]);`, "const { exec } = require('child_process');");
  assert.equal(flows(app('/img (http.*)/'), 'CWE-78'), 1);
  assert.equal(flows(app('/img (\\d+)/'), 'CWE-78'), 0);
});

test('zip extraction of an upload and whole request objects as view locals', () => {
  const zip = (from: string) => route(`const zip = new AdmZip(${from});\n  zip.extractAllTo('/srv/x', true);`, "const AdmZip = require('adm-zip');");
  assert.equal(flows(zip('req.body.archive'), 'CWE-22'), 1);
  assert.equal(flows(zip("'/srv/bundled.zip'"), 'CWE-22'), 0);
  assert.equal(flows(route("res.render('a', req.body);"), 'CWE-73'), 1);
  assert.equal(flows(route("res.render('a', { name: req.body.name });"), 'CWE-73'), 0);
});

test('the raw body of a plain http server, whatever its handler calls the request', () => {
  const server = (use: string) => ({ 'server.js': `const http = require('http');\nconst { exec } = require('child_process');\nhttp.createServer((incoming, outgoing) => {\n  let raw = '';\n  incoming.on('data', (part) => { raw += part; });\n  incoming.on('end', () => {\n    const order = JSON.parse(raw);\n    exec(${use});\n    outgoing.end();\n  });\n}).listen(80);` });
  assert.equal(flows(server("'print ' + order.label"), 'CWE-78'), 1);
  assert.equal(flows(server("'print ' + Number(order.label)"), 'CWE-78'), 0);
  const awaited = (use: string) => ({ 'server.js': `const http = require('http');\nconst { exec } = require('child_process');\nhttp.createServer(async (q, s) => {\n  const parts = [];\n  for await (const p of q) parts.push(p);\n  const text = Buffer.concat(parts).toString();\n  exec(${use});\n});` });
  assert.equal(flows(awaited("'say ' + text"), 'CWE-78'), 1);
  assert.equal(flows(awaited("'say hello'"), 'CWE-78'), 0);
});

test('a function picked from a table by name receives the input, also from another file', () => {
  const app = (run: string) => ({
    'src/actions.js': `const { exec } = require('child_process');\nfunction archive(name) { ${run} }\nfunction noop() {}\nmodule.exports = { archive, noop };`,
    'src/app.js': "const express = require('express');\nconst app = express();\nconst actions = require('./actions');\napp.post('/run', (req, res) => {\n  const act = actions[req.body.kind];\n  act(req.body.name);\n  res.end();\n});",
  });
  assert.equal(flows(app("exec('tar cf ' + name);"), 'CWE-78'), 1);
  assert.equal(flows(app("exec('tar cf backup');"), 'CWE-78'), 0);
});

test('a callback handed to a helper in another file sees the scope it was written in', () => {
  const app = (sql: string) => ({
    'src/lib/tx.js': 'exports.withClient = (work) => { const client = {}; return work(client); };',
    'src/app.js': `const express = require('express');\nconst { withClient } = require('./lib/tx');\nconst db = require('mysql').createConnection({});\nconst app = express();\napp.get('/x', (req, res) => {\n  const wanted = req.query.sort;\n  withClient(() => db.query(${sql}));\n  res.end();\n});`,
  });
  assert.equal(flows(app("'SELECT * FROM t ORDER BY ' + wanted"), 'CWE-89'), 1);
  assert.equal(flows(app("'SELECT * FROM t WHERE a = ?', [wanted]"), 'CWE-89'), 0);
});

test('SQL text joined over several statements is known by its text, whatever runs it', () => {
  const app = (add: string) => ({
    'src/store.js': 'module.exports = require("./pool");',
    'src/app.js': `const express = require('express');\nconst store = require('./store');\nconst app = express();\napp.get('/x', async (req, res) => {\n  let text = 'SELECT * FROM items WHERE 1 = 1';\n  if (req.query.tag) text += ${add};\n  text += ' LIMIT 5';\n  res.json(await store.any(text));\n});`,
  });
  assert.equal(flows(app("\" AND tag = '\" + req.query.tag + \"'\""), 'CWE-89'), 1);
  assert.equal(flows(app("' AND tag = 1'"), 'CWE-89'), 0);
  assert.equal(flows(route('const found = cache.any(req.body.text); res.json(found);'), 'CWE-89'), 0);
});

test('one checked value does not clear the others joined with it', () => {
  const app = (second: string) => route(`exec('cp ' + Number(req.body.id) + ' ' + ${second});`, "const { exec } = require('child_process');");
  assert.equal(flows(app('req.body.to'), 'CWE-78'), 1);
  assert.equal(flows(app('Number(req.body.to)'), 'CWE-78'), 0);
});

test('GraphQL root values and named resolvers receive client arguments', () => {
  const root = (use: string) => ({ 'src/graph.js': `const { exec } = require('child_process');\nconst api = {\n  lookup: ({ host }) => { exec(${use}); return ''; },\n};\napp.use('/graphql', graphqlHTTP({ schema, rootValue: api }));` });
  assert.equal(flows(root("'dig ' + host"), 'CWE-78'), 1);
  assert.equal(flows(root("'dig example.com'"), 'CWE-78'), 0);
  const named = (use: string) => ({ 'src/resolvers.js': `const { exec } = require('child_process');\nasync function lookup(parent, args, context) { exec(${use}); }\nmodule.exports = { Query: { lookup } };` });
  assert.equal(flows(named("'dig ' + args.host"), 'CWE-78'), 1);
  assert.equal(flows(named("'dig example.com'"), 'CWE-78'), 0);
});

test('Nest message handlers, Lambda events and Hapi payloads are input', () => {
  const grpc = (use: string) => ({ 'src/a.controller.ts': `import { exec } from 'child_process';\n@Controller()\nclass A {\n  @GrpcMethod('Tools', 'Run')\n  run(data: any) { exec(${use}); }\n}` });
  assert.equal(flows(grpc("'x ' + data.arg"), 'CWE-78'), 1);
  assert.equal(flows(grpc("'x'"), 'CWE-78'), 0);
  const lambda = (use: string) => ({ 'src/handler.js': `const { exec } = require('child_process');\nexports.handler = async (event) => {\n  const input = JSON.parse(event.body);\n  exec(${use});\n};` });
  assert.equal(flows(lambda("'x ' + input.arg"), 'CWE-78'), 1);
  assert.equal(flows(lambda("'x'"), 'CWE-78'), 0);
});

test('a query value that can only be text or was validated is not an operator object', () => {
  const app = (body: string) => ({ 'src/app.js': `const express = require('express');\nconst User = require('mongoose').model('U', {});\nconst app = express();\napp.post('/x', async (req, res) => {\n  ${body}\n});` });
  const count = (body: string) => flows(app(body), 'CWE-943');
  assert.equal(count('const { nick } = req.body;\n  res.json(await User.findOne({ nick }));'), 1);
  assert.equal(count('const { nick } = req.body;\n  if (!(nick.length > 2)) return res.end();\n  res.json(await User.findOne({ nick }));'), 0);
  assert.equal(count('const doc = { nick: req.body.nick };\n  const outcome = checkSchema.validate(doc);\n  if (outcome.error) return res.end();\n  res.json(await User.findOne({ nick: doc.nick }));'), 0);
  assert.equal(count('const doc = { nick: req.body.nick };\n  const outcome = checkSchema.validate(doc);\n  if (outcome.error) return res.end();\n  res.json(await User.findOne({ nick: req.body.other }));'), 1);
  assert.equal(count('res.json(await User.findById(req.body.id));'), 1);
  assert.equal(count('res.json(await User.findById(String(req.body.id)));'), 0);
  assert.equal(count('const { id } = req.body;\n  if (ObjectId.isValid(id)) res.json(await User.findById(id));'), 0);
});

test('an exact pattern match or a fixed table of names clears a file path', () => {
  const app = (check: string) => route(`const which = req.body.which;\n  ${check}\n  res.send(fs.readFileSync(path.join('/srv/docs', which)));`, "const fs = require('fs');\nconst path = require('path');\nconst DOCS = { a: 'a.pdf', b: 'b.pdf' };\nconst MONTH = /^(\\d{4})-(0[1-9]|1[0-2])$/;");
  assert.equal(flows(app(''), 'CWE-22'), 1);
  assert.equal(flows(app('const m = MONTH.exec(which);\n  if (!m) return res.end();'), 'CWE-22'), 0);
  assert.equal(flows(app('const m = /^\\d+/.exec(which);\n  if (!m) return res.end();'), 'CWE-22'), 1);
  assert.equal(flows(app('if (!Object.values(DOCS).includes(which)) return res.end();'), 'CWE-22'), 0);
});

test('an address looked up from a client host name, and a client-chosen header name', () => {
  const dns = (host: string) => ({ 'src/app.js': `const dns = require('dns');\nconst axios = require('axios');\nconst express = require('express');\nconst app = express();\napp.get('/x', (req, res) => {\n  dns.lookup(${host}, (err, address) => { axios.get('http://' + address + '/status').then(() => res.end()); });\n});` });
  assert.equal(flows(dns('req.query.host'), 'CWE-918'), 1);
  assert.equal(flows(dns("'example.com'"), 'CWE-918'), 0);
  assert.equal(flows(route("res.setHeader(req.body.name, 'on');"), 'CWE-113'), 1);
  assert.equal(flows(route("res.setHeader('X-Mode', 'on');"), 'CWE-113'), 0);
});

test('a home-made recursive merge of the request body', () => {
  const app = (skip: string) => route('const settings = blend({}, req.body); res.json(settings);', `function blend(into, from) {\n  for (const key in from) {\n    ${skip}\n    if (typeof from[key] === 'object') into[key] = blend(into[key] || {}, from[key]);\n    else into[key] = from[key];\n  }\n  return into;\n}`);
  assert.equal(flows(app(''), 'CWE-1321'), 1);
  assert.equal(flows(app("if (key === '__proto__' || key === 'constructor') continue;"), 'CWE-1321'), 0);
});

test('requiring a computed module is reported only when the request names it', () => {
  const rules = (content: string) => runLayer2AstAnalysis(files({ 'src/routes/a.js': content }), 'fullstack').detections.filter((d) => d.ruleId === 'BE-DYNAMIC-CODE-EXEC').length;
  assert.equal(rules("app.get('/x', (req, res) => { res.json(require('./plugins/' + req.query.name)); });"), 1);
  assert.equal(rules("for (const file of fs.readdirSync(dir)) require(path.join(dir, file));"), 0);
});

test('Python: an http.server handler passed to another class', async () => {
  const app = (use: string) => `import os\nfrom http.server import BaseHTTPRequestHandler\nfrom urllib.parse import urlparse, parse_qs\n\nclass Web(BaseHTTPRequestHandler):\n    def do_GET(self):\n        parts = urlparse(self.path)\n        self.fields = parse_qs(parts.query)\n        PAGES[parts.path].show(self)\n\nclass Ping:\n    def show(self, web):\n        target = web.fields.get('target')[0]\n        os.system(${use})\n`;
  assert.ok(await python(app("'ping ' + target"), 'CWE-78'));
  assert.ok(!(await python(app("'ping localhost'"), 'CWE-78')));
});

test('Python: flask.request through the module, older base64 names, and curl in a command', async () => {
  const app = (body: string) => `import base64, flask, os, requests, re\napp = flask.Flask(__name__)\n@app.route('/x', methods=['POST'])\ndef x():\n    ${body}\n    return 'ok'\n`;
  assert.ok(await python(app("exec(base64.decodebytes(flask.request.form['c']))"), 'CWE-94'));
  assert.ok(!(await python(app("exec(base64.decodebytes(b'cHJpbnQoMSk='))"), 'CWE-94')));
  assert.ok(await python(app("os.system(f\"curl -s {flask.request.form['u']}\")"), 'CWE-918'));
  assert.ok(!(await python(app("os.system(f\"curl -s https://example.com/{flask.request.form['u']}\")"), 'CWE-918')));
  assert.ok(await python(app("requests.get(flask.request.form['base'] + '/items')"), 'CWE-918'));
  assert.ok(!(await python(app("requests.get(f\"{app.config.API}/items/{flask.request.form['id']}\")"), 'CWE-918')));
});

test('Python: names reduced to safe characters, own paths and checked URL prefixes', async () => {
  const app = (body: string) => `import os, re\nfrom flask import Flask, request, redirect\napp = Flask(__name__)\n@app.route('/x/<who>')\ndef x(who):\n    name = request.args.get('name')\n    ${body}\n`;
  assert.ok(await python(app("return open(os.path.join('/srv', name)).read()"), 'CWE-22'));
  assert.ok(!(await python(app("return open(os.path.join('/srv', re.sub(r'[^\\w-]', '_', name))).read()"), 'CWE-22')));
  assert.ok(await python(app("return open(os.path.join('/srv', re.sub(r'[^\\w./-]', '_', name))).read()"), 'CWE-22'));
  assert.ok(!(await python(app("return redirect('/users/%s/home' % who)"), 'CWE-601')));
  assert.ok(await python(app("return redirect('/%s' % name)"), 'CWE-601'));
  assert.ok(!(await python(app("return redirect(request.path + '?' + name)"), 'CWE-601')));
  assert.ok(!(await python(app("if name.startswith('https://example.com/'):\n        return redirect(name)\n    return 'x'"), 'CWE-601')));
  assert.ok(await python(app("if name.startswith('https://example.com'):\n        return redirect(name)\n    return 'x'"), 'CWE-601'));
});

test('Python: SQL built only from constants and settings', async () => {
  const app = (value: string) => `import sqlite3\ndef label(x):\n    return x.upper()\ndef setup(config, given):\n    conn = sqlite3.connect('a.db')\n    names = ['a', 'b']\n    for name in names:\n        conn.execute("INSERT INTO t VALUES ('{}')".format(${value}))\n`;
  assert.ok(await python(app('given'), 'CWE-89'));
  for (const own of ['name', "label('x')", "config['db_name']"]) assert.ok(!(await python(app(own), 'CWE-89')), own);
});

const LOAD = "const db = require('mysql').createConnection({});\nfunction load(v) { return db.query('SELECT * FROM t WHERE id = ' + v); }";

test('a callback called straight on a request value is handed that value', () => {
  assert.equal(flows(route('req.body.ids.forEach((id) => load(id));', LOAD), 'CWE-89'), 1);
  assert.equal(flows(route('const rows = req.body.ids.map((id) => load(id));', LOAD), 'CWE-89'), 1);
  assert.equal(flows(route('req.body.ids.forEach((id) => load(Number(id)));', LOAD), 'CWE-89'), 0);
  assert.equal(flows(route('req.body.ids.forEach(() => load(1));', LOAD), 'CWE-89'), 0);
});

test('a chain of callbacks costs work per link, not double for each', () => {
  const chain = `const ids = req.body.ids; ids${'.map((id) => load(id)).sort()'.repeat(8)};`;
  const result = runLayer3SourceToSink(files(route(chain, LOAD)), 'fullstack', { maxCallEdges: 60 });
  assert.equal(result.detections.filter((d) => d.cweId === 'CWE-89').length, 1);
  assert.deepEqual(result.limitations, []);
});

const js = (code: string, rule: string) => runLayer2AstAnalysis(files({ 'src/app.js': code }), 'fullstack').detections.filter((d) => d.ruleId === rule);
const py = async (code: string, rule: string) =>
  (await new PythonLanguageAdapter().analyze({ files: files({ 'app.py': code }), mode: 'fullstack' })).detections.filter((d) => d.ruleId === rule);
const flask = (body: string, head = '', path = '/x') =>
  `import os, sqlite3\nfrom flask import Flask, request, send_file\napp = Flask(__name__)\n${head}\n@app.route("${path}")\ndef view(${/<(\w+)>/.exec(path)?.[1] ?? ''}):\n    ${body.replace(/\n/g, '\n    ')}\n`;

test('code weaknesses count only in files that ship', () => {
  const at = (file: string, ruleId = 'TAINT-SQL-INJECTION', source = 'process.argv') =>
    scopeDetections([{ ruleId, file, line: 1, engine: 'x', taintPath: [{ role: 'source', label: source, file, line: 1, snippet: '' }] } as unknown as RawDetection]).kept.length;
  for (const file of ['test/a.test.js', 'tests/test_a.py', 'packages/a/examples/x.ts', 'docs/conf.py', 'scripts/gen.mjs', 'server/scripts/load.py', 'src/app/scripts/fill.py']) assert.equal(at(file), 0, file);
  for (const file of ['src/app.js', 'public/scripts/post.js', 'src/scripts/run.js', 'src/testimonials/a.js', 'prisma/seed.ts', 'src/docs/a.js']) assert.equal(at(file), 1, file);
  assert.equal(at('scripts/server.js', 'TAINT-PATH-TRAVERSAL', 'req.query.file'), 1);
  assert.equal(at('test/a.js', 'SEC-AWS-KEY'), 1);
});

test('one Python cause is reported once', () => {
  const d = (engine: string, line: number) => ({ ruleId: 'PY-JWT-UNVERIFIED', file: 'a.py', line, engine }) as unknown as RawDetection;
  const [tree, lines] = ['Python AST Security Engine', 'Layer 1 — Config & Secret Analyzer'];
  assert.equal(scopeDetections([d(tree, 10), d(lines, 12)]).kept.length, 1);
  assert.equal(scopeDetections([d(tree, 10), d(lines, 40)]).kept.length, 2);
});

test('a token read before it is verified matters only when its claims are used', () => {
  const peek = (use: string) => js(`const jwt = require('jsonwebtoken');\nfunction f(token) {\n  ${use}\n}`, 'BE-JWT-DECODE-UNVERIFIED').length;
  assert.equal(peek('const { exp } = jwt.decode(token);\n  return exp;'), 0);
  assert.equal(peek('const user = jwt.decode(token);\n  return user.id;'), 1);
});

test('the Python twin: the issuer picks the key, the subject logs somebody in', async () => {
  const peek = (use: string) => py(`import jwt\ndef f(token):\n    claims = jwt.decode(token, options={"verify_signature": False})\n    return ${use}\n`, 'PY-JWT-UNVERIFIED');
  assert.equal((await peek('claims.get("iss")')).length, 0);
  assert.ok((await peek('claims["sub"]')).length > 0);
});

test('a digest that is only the input of a slow hash does not store the password', () => {
  const save = (kdf: string) => js(`const crypto = require('crypto');\nconst md5 = (s) => crypto.createHash('md5').update(s).digest('hex');\nfunction seal(v) { return ${kdf}; }\nfunction save(db, password) { db.put(seal(md5(password))); }`, 'BE-WEAK-PASSWORD-HASH').length;
  assert.equal(save("crypto.pbkdf2Sync(v, 'x', 600000, 32, 'sha256')"), 0);
  assert.equal(save("'v1:' + v"), 1);
});

test('an expired token may still sign out, but not sign in', () => {
  const check = (name: string) => js(`const jwt = require('jsonwebtoken');\nconst ${name} = async function (req) {\n  return jwt.verify(req.token, KEY, { ignoreExpiration: true });\n};`, 'BE-JWT-WEAK-OPTIONS').length;
  assert.equal(check('logout'), 0);
  assert.ok(check('login') > 0);
});

test('a project function is a query sink only when it runs a query', async () => {
  const via = (body: string) => py(flask('return str(run(request.args.get("q")))', `def run(ctx):\n    return ${body}\n`), 'PY-SQL-INJECTION');
  assert.equal((await via('Pipeline().execute(ctx)')).length, 0);
  assert.ok((await via('db.execute(ctx)')).length > 0);
});

test('merging into an object made on the spot changes no prototype', () => {
  const merge = (out: string) => js(`function merge(target, source) {\n  const out = ${out};\n  for (const key of Object.keys(source)) {\n    if (typeof source[key] === 'object') out[key] = merge(out[key], source[key]);\n    else out[key] = source[key];\n  }\n  return out;\n}`, 'BE-PROTOTYPE-POLLUTION').length;
  assert.equal(merge('{ ...target }'), 0);
  assert.equal(merge('target'), 1);
});

test('path checks: a refused `..` below a directory, a plain file name, and a helper that throws', () => {
  const read = (check: string, path: string, head = '') => flows(route(`const name = req.body.name;\n  ${check}\n  res.send(fs.readFileSync(${path}));`, `const fs = require('fs');\nconst path = require('path');\n${head}`), 'CWE-22');
  assert.equal(read("if (name.includes('..')) return res.end();", "path.join('/srv/data', name)"), 0);
  assert.equal(read("if (name.includes('..')) return res.end();", 'name'), 1);
  assert.equal(read('if (!OK.test(name)) return res.end();', "path.join('/srv/data', name)", 'const OK = /^[a-z0-9][\\w.-]*$/;'), 0);
  assert.equal(read('if (!OK.test(name)) return res.end();', "path.join('/srv/data', name)", 'const OK = /^[\\w./-]*$/;'), 1);
  const helper = (refuse: string) => `function safeJoin(root, name) {\n  const to = path.resolve(root, name);\n  if (!isWithinRoot(root, to)) ${refuse}\n  return to;\n}`;
  assert.equal(read('', "safeJoin('/srv/data', name)", helper("throw new Error('no');")), 0);
  assert.equal(read('', "safeJoin('/srv/data', name)", helper("console.log('odd');")), 1);
});

test('an open file, a task runner and a project class are not the sinks they sound like', () => {
  assert.equal(flows(route("const f = await fs.promises.open('/srv/a', 'w');\n  await f.writeFile(req.body.text);", "const fs = require('fs');"), 'CWE-22'), 0);
  assert.equal(flows(route("await fs.promises.writeFile(req.body.path, 'x');", "const fs = require('fs');"), 'CWE-22'), 1);
  assert.equal(flows(route('await ctx.executor.execute(req.body.code);'), 'CWE-89'), 0);
  assert.equal(flows(route("await connection.execute('SELECT * FROM t WHERE a = ' + req.body.code);"), 'CWE-89'), 1);
});

test('the address of the page with a changed query is no open redirect', () => {
  const page = (go: string) => flows({ 'src/page.js': `const url = new URL(window.location.href);\nurl.searchParams.set('lang', 'en');\nwindow.location.assign(${go});` }, 'CWE-601');
  assert.equal(page('url.toString()'), 0);
  assert.equal(page("url.searchParams.get('next')"), 1);
});

test('the key of a table chooses an entry, it is not the entry', async () => {
  const pick = (value: string) => py(flask(`name = request.args.get("n")\npath = ${value}\nreturn open(path).read()`, 'FILES = {n: "/srv/" + n for n in os.listdir("/srv")}'), 'PY-PATH-TRAVERSAL');
  assert.equal((await pick('FILES.get(name)')).length, 0);
  assert.ok((await pick('FILES.get("a", name)')).length > 0);
});

test('each part of a returned pair keeps its own taint', async () => {
  const search = (clause: string) => py(flask('where, params = build(request.args.get("q"))\nreturn str(sqlite3.connect("d").cursor().execute("SELECT * FROM t WHERE " + where, params).fetchall())', `def build(q):\n    return ${clause}, [q]\n`), 'PY-SQL-INJECTION');
  assert.equal((await search('"a = ?"')).length, 0);
  assert.ok((await search('"a = \'" + q + "\'"')).length > 0);
});

test('one route segment with an extension stays in its directory', async () => {
  const load = (name: string) => py(flask(`return open(os.path.join("/srv", ${name})).read()`, '', '/h/<host>'), 'PY-PATH-TRAVERSAL');
  assert.equal((await load('f"{host}.json"')).length, 0);
  assert.ok((await load('host')).length > 0);
});

test('SQL put together from fixed pieces and placeholders', async () => {
  const run = (setup: string, part: string) => py(`import sqlite3\nCOLUMNS = ("a", "b")\ndef save(db, rows, wide, name):\n    ${setup}\n    db.execute(f"INSERT INTO t (a, {${part}}) VALUES (?, ?)", rows)\n`, 'PY-SQL-INJECTION');
  assert.equal((await run('cols = ", ".join(COLUMNS)', 'cols')).length, 0);
  assert.equal((await run('cols = "b" if wide else "c"', 'cols')).length, 0);
  assert.ok((await run('cols = name.strip()', 'cols')).length > 0);
});

test('ECB and predictable nonces are advice; DES and predictable tokens are not', async () => {
  const level = async (code: string, rule: string) => (await py(code, rule))[0]?.confidence;
  assert.equal(await level('from Crypto.Cipher import AES\ndef f(k):\n    return AES.new(k, AES.MODE_ECB)\n', 'PY-WEAK-HASH'), 'Medium');
  assert.equal(await level('from Crypto.Cipher import DES\ndef f(k):\n    return DES.new(k)\n', 'PY-WEAK-HASH'), 'High');
  assert.equal(await level('import random\ndef f():\n    nonce = random.randint(0, 9999)\n    return nonce\n', 'PY-INSECURE-RANDOM'), 'Medium');
  assert.equal(await level('import random\ndef f():\n    token = random.randint(0, 9999)\n    return token\n', 'PY-INSECURE-RANDOM'), 'High');
});

test('an upload handler with a size limit', () => {
  const up = (options: string) => js(`const multer = require('multer');\nconst upload = multer({ dest: 'up/'${options} });`, 'BE-UNRESTRICTED-UPLOAD').length;
  assert.equal(up(', limits: { fileSize: 1000000 }'), 0);
  assert.equal(up(''), 1);
});

test('SQL text that puts its own quotes around a parameter', () => {
  const lookup = (signature: string, body: string) => ({ 'src/lookup.js': `const db = require('./db');\nfunction find(${signature}) {\n  ${body}\n}\nmodule.exports = { find };` });
  assert.equal(flows(lookup('name', "return db.query(\"SELECT * FROM boats WHERE name = '\" + name + \"'\");"), 'CWE-89'), 1);
  assert.equal(flows(lookup('term', "const text = `SELECT * FROM boats WHERE name LIKE '%${term}%'`;\n  return db.all(text);"), 'CWE-89'), 1);
  assert.equal(flows(lookup('name', "return db.query('SELECT * FROM boats WHERE name = ?', [name]);"), 'CWE-89'), 0);
  assert.equal(flows(lookup('name', "return db.query(sql`SELECT * FROM boats WHERE name = '${name}'`);"), 'CWE-89'), 0);
  assert.equal(flows(lookup('name', "return db.query(`SELECT * FROM boats WHERE name = '${db.escape(name)}'`);"), 'CWE-89'), 0);
  assert.equal(flows(lookup('name', "if (!NAMES.includes(name)) return null;\n  return db.query(`SELECT * FROM boats WHERE name = '${name}'`);"), 'CWE-89'), 0);
  assert.equal(flows({ 'src/lookup.ts': "export function find(day: Date) { return db.query(`SELECT * FROM boats WHERE day = '${day}'`); }" }, 'CWE-89'), 0);
});

test('one statement reached by a request is one finding', () => {
  assert.equal(flows(route('res.send(await find(req.query.name));', "const find = (name) => db.query(`SELECT * FROM boats WHERE name = '${name}'`);"), 'CWE-89'), 1);
});

test('line breaks cannot survive in an id or in serialised text', () => {
  const head = "const mongoose = require('mongoose');";
  assert.equal(flows(route('const { note } = req.body;\n  console.log(`note ${note}`);', head), 'CWE-117'), 1);
  assert.equal(flows(route('const { note } = req.body;\n  const text = JSON.stringify(note);\n  console.log(`note ${text}`);', head), 'CWE-117'), 0);
  assert.equal(flows(route('const { note } = req.body;\n  if (!mongoose.isValidObjectId(note)) return res.end();\n  console.log(`note ${note}`);', head), 'CWE-117'), 0);
  assert.equal(flows(route('const { note } = req.body;\n  const found = await Note.findById(note);\n  console.log(`note ${note}`);', head), 'CWE-117'), 0);
});

test('operators stripped from every request', () => {
  const app = (use: string) => route('res.send(await User.findOne({ name: req.body.name }));', `const mongoose = require('mongoose');\nconst mongoSanitize = require('express-mongo-sanitize');\n${use}`);
  assert.ok(flows(app(''), 'CWE-943') > 0);
  assert.equal(flows(app('app.use(mongoSanitize());'), 'CWE-943'), 0);
});

test('a search term made literal before it becomes a pattern', () => {
  const search = (term: string) => route(`const found = await notes();\n  res.json(found.filter((n) => new RegExp(${term}, 'i').test(n.title)));`);
  assert.ok(flows(search('req.body.q'), 'CWE-1333') > 0);
  assert.equal(flows(search("req.body.q.replace(/[.*+?^${}()|[\\]\\\\]/g, '\\\\$&')"), 'CWE-1333'), 0);
});
