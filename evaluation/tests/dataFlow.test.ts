/** Data-flow injection rules: each shape that must be reported has a safe twin that must not. */
import assert from 'node:assert/strict';
import test from 'node:test';
import type { IngestedFile } from '../../shared/types';
import { runLayer2AstAnalysis } from '../../server/engine/layer2AstAnalyzer';
import { backtracksExponentially, runLayer3SourceToSink } from '../../server/engine/layer3SourceToSink';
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

test('a chain of callbacks costs work per link, not double for each', () => {
  const head = "const db = require('mysql').createConnection({});\nfunction load(v) { return db.query('SELECT * FROM t WHERE id = ' + v); }";
  const chain = `req.body.ids${'.map((id) => load(id))'.repeat(10)};`;
  const result = runLayer3SourceToSink(files(route(chain, head)), 'fullstack', { maxCallEdges: 300 });
  assert.equal(result.detections.filter((d) => d.cweId === 'CWE-89').length, 1);
  assert.deepEqual(result.limitations, []);
});
test('probe', () => {
  const db = "const db = require('mysql').createConnection({});\n";
  const load = "function load(v) { return db.query('SELECT * FROM t WHERE id = ' + v); }";
  const n = (body: string, head = db + load) => { const r = runLayer3SourceToSink(files(route(body, head)), 'fullstack', { maxCallEdges: 300 }); return `${r.detections.map((d) => d.cweId).join('+')}/${r.limitations.length}`; };
  const cost = (body: string, head = db + load) => { for (let e = 1; e < 400; e++) if (runLayer3SourceToSink(files(route(body, head)), 'fullstack', { maxCallEdges: e }).limitations.length === 0) return e; return 400; };
  const chain = (k: number) => `req.body.ids${'.map((id) => load(id))'.repeat(k)};`;
  const sorted = (k: number) => `const a = req.body.ids; a${'.map((x) => load(x)).sort()'.repeat(k)};`;
  assert.fail(JSON.stringify({
    direct: n('load(req.body.id);'), one: n('req.body.ids.map((id) => load(id));'), arg: n('req.body.ids.map((x) => load(x));'), block: n('req.body.ids.map((id) => { load(id); });'),
    inline: n("req.body.ids.map((id) => db.query('SELECT * FROM t WHERE id = ' + id));"), variable: n('const ids = req.body.ids; ids.map((id) => load(id));'), each: n('req.body.ids.forEach((id) => load(id));'), assigned: n('const x = req.body.ids.map((id) => load(id));'),
    ten: n(chain(10)), costs: [1, 2, 3, 4, 5, 6].map((k) => cost(chain(k))), sorted: [1, 2, 3, 4, 5].map((k) => cost(sorted(k))), then: [1, 2, 3, 4].map((k) => cost(`load(req.body.id)${'.then((x) => load(req.body.b))'.repeat(k)};`)),
  }));
});
