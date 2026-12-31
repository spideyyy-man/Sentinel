// General causes behind misses and false alarms on unseen code: the dangerous form is reported, its harmless twins are not.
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
  return scan.findings.filter((f) => rule.test(f.ruleId ?? '')).map((f) => `${f.ruleId} ${f.primaryFile}:${f.primaryLine} ${f.verificationStatus}`);
}
function check(name: string, rule: RegExp, loud: Files[], quiet: Files[]) {
  test(name, async () => {
    for (const files of loud) assert.notDeepEqual(await rules(files, rule), [], `dangerous: ${JSON.stringify(files)}`);
    for (const files of quiet) assert.deepEqual(await rules(files, rule), [], `harmless: ${JSON.stringify(files)}`);
  });
}

const app = (body: string) => ({ 'server.js': `const express = require('express');\nconst app = express();\napp.get('/go', (req, res) => {\n  const next = req.query.next;\n${body}\n});\napp.listen(3000);\n` });
check('a redirect written as a Location header', /OPEN-REDIRECT/, [
  app("  res.setHeader('Location', next);\n  res.status(302).end();"),
  app("  res.set('location', next);\n  res.sendStatus(302);"),
  app('  res.writeHead(302, { Location: next });\n  res.end();'),
], [
  app("  res.setHeader('Location', '/items/' + next);\n  res.status(302).end();"),
  app("  res.setHeader('X-Next', next);\n  res.end();"),
  app("  res.setHeader('Location', req.cookies['last-url'] ?? '/');\n  res.status(302).end();"),
  app('  res.writeHead(201, { Location: next });\n  res.end();'),
  app("  if (!['/home', '/shop'].includes(next)) return res.status(400).end();\n  res.setHeader('Location', next);\n  res.status(302).end();"),
]);

const reader = (helper: string, guard: string, extra: Files = {}) => ({ ...extra, 'server.js': `const express = require('express');\nconst fs = require('fs');\nconst path = require('path');\n${helper}\nconst app = express();\napp.get('/scan/:id', (req, res) => {\n  const id = req.params.id;\n  ${guard}\n  res.send(fs.readFileSync(path.join('/data', id + '.json'), 'utf8'));\n});\napp.listen(3000);\n` });
const asks = 'if (!isId(id)) return res.status(404).end();';
check('a file name vouched for by a small yes-or-no function', /PATH-TRAVERSAL/, [
  reader('', ''),
  reader("const isId = (v) => typeof v === 'string' && v.length < 40;", asks),
  reader('const isId = (v) => /^[a-z0-9]{6,40}$/.test(v) || v.length < 40;', asks),
  reader('const isId = (v) => /^[a-z0-9./]{6,40}$/.test(v);', asks),
  reader('const isId = (v) => /^[a-z0-9]{6,40}$/m.test(v);', asks),
  reader('const isId = async (v) => /^[a-z0-9]{6,40}$/.test(v);', asks),
  reader('const isId = (v) => /^[a-z0-9]{6,40}$/.test(v);', 'if (isId(id)) return res.status(404).end();'),
], [
  reader("const isId = (v) => typeof v === 'string' && /^[a-z0-9]{6,40}$/.test(v);", asks),
  reader('const ID = /^[a-f0-9]{16}$/;\nfunction isId(value) {\n  return ID.test(value);\n}', asks),
  reader('const ID = /^[a-f0-9]{16}$/;', "if (!ID.test(id ?? '')) return res.status(404).end();"),
  reader("const { isId } = require('./ids');", asks, { 'ids.js': 'function isId(v) { return /^[a-z0-9]{6,40}$/.test(v); }\nmodule.exports = { isId };\n' }),
]);

const seal = (setup: string, key: string, iv: string) => ({ 'src/seal.ts': `import crypto from 'crypto';\n${setup}\nexport function seal(text: string) {\n  const c = crypto.createCipheriv('aes-256-cbc', ${key}, ${iv});\n  return c.update(text, 'utf8', 'hex') + c.final('hex');\n}\n` });
const LAMP = "'orchard-lamp-77-orchard-lamp-77'";
check('an encryption key in the source', /HARDCODED|SECRET/, [
  seal(`const K = ${LAMP};`, 'Buffer.from(K)', 'crypto.randomBytes(16)'),
  seal(`class Box { static K = ${LAMP}; }`, 'Box.K', 'crypto.randomBytes(16)'),
  seal('', LAMP, 'crypto.randomBytes(16)'),
], [
  seal('const K = process.env.BOX_KEY!;', "Buffer.from(K, 'hex')", 'crypto.randomBytes(16)'),
  { 'src/seal.test.ts': seal(`const K = ${LAMP};`, 'K', 'crypto.randomBytes(16)')['src/seal.ts'] },
  seal("let K = 'unset';\nK = loadKey();", 'K', 'crypto.randomBytes(16)'),
]);
check('the same IV for every message', /BE-FIXED-IV/, [
  seal("const IV = 'lamp-lamp-lamp-1';", 'process.env.K!', 'IV'),
  seal("class Box { static IV = Buffer.from('lamp-lamp-lamp-1'); }", 'process.env.K!', 'Box.IV'),
], [
  seal('const IV = crypto.randomBytes(16);', 'process.env.K!', 'IV'),
  seal("const IV = 'lamp-lamp-lamp-1';\nconst once = crypto.randomBytes(32);", 'once', 'IV'),
]);

const merger = (guard: string) => ({ 'src/store.js': `class Store {\n  mix(target, source) {\n    for (const key in source) {\n      ${guard}\n      if (typeof source[key] === 'object') this.mix(target[key], source[key]);\n      else target[key] = source[key];\n    }\n  }\n}\nmodule.exports = Store;\n` });
check('a recursive merge that is a method', /PROTOTYPE-POLLUTION/, [merger('')], [merger("if (key === '__proto__' || key === 'constructor') continue;")]);

const page = (name: string, setup = '') => ({
  'app.py': `from flask import Flask, render_template, request\napp = Flask(__name__)\n${setup}\n@app.route("/hi")\ndef hi():\n    return render_template("${name}", who=request.args.get("who"))\n`,
  [`templates/${name}`]: '<p>{{ who }}</p>\n',
});
check('Flask escapes by file extension', /XSS/, [page('hi.j2'), page('hi.html.j2')], [page('hi.html'), { ...page('hi.j2'), 'templates/hi.j2': '<p>{{ who|e }}</p>\n' }]);
test('a project that sets its own escaping is asked about, not accused', async () => {
  for (const setup of ['app.jinja_env.autoescape = True', 'app.jinja_options = {"autoescape": True}']) {
    for (const found of await rules(page('hi.j2', setup), /XSS/)) assert.match(found, /Needs Review$/);
  }
  for (const found of await rules(page('hi.j2'), /XSS/)) assert.doesNotMatch(found, /Needs Review$/);
});

const view = (line: string) => ({ 'package.json': '{"dependencies":{"express":"4","swig-templates":"2"}}', 'app.js': "const swig = require('swig-templates');\nconst app = require('express')();\napp.engine('html', swig.renderFile);\n", 'views/row.html': `${line}\n` });
check('raw output that is encoded one filter later', /RAW-HTML/, [
  view('<div>{{ row.name | safe }}</div>'),
  view(`<a onclick="open('{{ row.id | json | safe | url_encode }}')">x</a>`),
], [view('<form action="/rows/{{ row.id | json | safe | url_encode }}?q=1"></form>')]);

check('settings read only by the tests', /HARDCODED|SECRET|SEC-/, [{ 'conf/shop.cfg': '[auth]\nsecret_key = orchard-lamp-77\n' }], [{ 'conf/shop_test.cfg': '[auth]\nsecret_key = orchard-lamp-77\n' }]);
