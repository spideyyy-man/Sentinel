import assert from 'node:assert/strict';
import test from 'node:test';
import { runLayer3SourceToSink } from '../../server/engine/layer3SourceToSink';
import { findOpenAppFiles } from '../../server/engine/openApps';
import { runLayer1ConfigAndSecrets } from '../../server/engine/layer1ConfigSecrets';
import type { IngestedFile } from '../../shared/types';

const files = (sources: Record<string, string>) =>
  Object.entries(sources).map(([path, content]) => ({ path, content, size: content.length, extension: path.slice(path.lastIndexOf('.')), isBinary: false })) as unknown as IngestedFile[];
const hits = (source: string, rule: RegExp) =>
  runLayer3SourceToSink(files({ 'src/app.js': source }), 'fullstack').detections.filter((d) => rule.test(d.ruleId)).length;

const app = (body: string, head = '') => `const express = require('express');\nconst app = express();\n${head}\napp.get('/x', (req, res) => {\n  ${body}\n});`;

test('a message handler is an input', () => {
  const head = `const WebSocket = require('ws');\nconst { exec } = require('child_process');\nconst wss = new WebSocket.Server({ port: 1 });\n`;
  assert.equal(hits(`${head}wss.on('connection', (socket) => socket.on('message', (data) => exec('ping ' + data)));`, /CMD/), 1);
});

test('membership in a literal list and an anchored pattern close a value, whatever the names are', () => {
  const sink = `const list = ['a', 'b'];`;
  assert.equal(hits(app(`const v = req.query.v;\n  eval(v);`, sink), /CODE|EXEC|EVAL/), 1);
  assert.equal(hits(app(`const v = req.query.v;\n  if (!list.includes(v)) return res.end();\n  eval(v);`, sink), /CODE|EXEC|EVAL/), 0);
  assert.equal(hits(app(`if (!list.includes(req.query.v)) return res.end();\n  require('child_process').exec('ls ' + req.query.v);`, sink), /CMD/), 0);
});

test('a callback given to a project function and a local Map carry the value', () => {
  const head = `const { exec } = require('child_process');\nfunction each(value, then) { then(value); }`;
  assert.equal(hits(app(`each(req.query.v, (x) => exec('ls ' + x));`, head), /CMD/), 1);
  assert.equal(hits(app(`const m = new Map();\n  m.set('k', req.query.v);\n  exec('ls ' + m.get('k'));`, head), /CMD/), 1);
});

test('XPath and lodash path writes are sinks', () => {
  assert.equal(hits(app(`xpath.select("//u[@n='" + req.query.v + "']", doc);`, `const xpath = require('xpath');`), /XPATH/), 1);
  assert.equal(hits(app(`_.set(store, req.query.path, 1);`, `const _ = require('lodash');`), /PROTOTYPE/), 1);
});

test('an app that knows no callers has no authorization to miss; its sibling does not count', () => {
  const open = findOpenAppFiles(files({
    'a/app.js': `const app = require('express')(); const x = express(); app.listen(1);`,
    'b/app.js': `const app = express(); const jwt = require('jsonwebtoken'); require('./routes');`,
    'b/routes.js': `module.exports = 1;`,
  }));
  assert.deepEqual([...open], ['a/app.js']);
});

test('a project service named query is not a database, and a documentation key is not a secret', () => {
  const nest = `@Controller('c')\nclass C {\n  @Post()\n  async ask(@Body() m) {\n    return this.chatService.query(m);\n  }\n}`;
  assert.equal(hits(nest, /SQL/), 0);
  const found = (path: string, content: string, rule: string) => runLayer1ConfigAndSecrets(files({ [path]: content }), 'fullstack').detections.filter((d) => d.ruleId === rule).map((d) => d.line);
  assert.deepEqual(found('a.js', `const id = 'AKIAIOSFODNN7EXAMPLE';`, 'SEC-AWS-KEY'), []);
  assert.deepEqual(found('.env', `PORT=3000\nDB_PASSWORD=\n`, 'CFG-COMMITTED-ENV'), []);
  assert.deepEqual(found('.env', `PORT=3000\nJWT_SECRET=s3cretvalue\n`, 'CFG-COMMITTED-ENV'), [2]);
});

test('$where runs a string it is given', () => {
  const head = `const mongoose = require('mongoose');\nconst Model = mongoose.model('T');`;
  assert.equal(hits(app("const query = { $where: `this.a == '${req.query.a}'` };\n  Model.find(query);", head), /NOSQL/), 1);
});
