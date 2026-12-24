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
