import test from 'node:test';
import assert from 'node:assert/strict';
import './ruleCoverage.test'; // package.json lists test files explicitly
import { runLayer1ConfigAndSecrets } from '../../server/engine/layer1ConfigSecrets';
import { runLayer2AstAnalysis } from '../../server/engine/layer2AstAnalyzer';
import { runLayer3SourceToSink } from '../../server/engine/layer3SourceToSink';

const file = (content: string, p = 'src/routes/app.ts') => ({ path: p, content, size: Buffer.byteLength(content) });
const handler = (body: string, head = '') =>
  file(`import express from 'express';\n${head}\nconst app = express();\napp.get('/x', (req, res) => {\n  ${body}\n});\n`);
const rules = (body: string, head = '') =>
  runLayer3SourceToSink([handler(body, head)], 'fullstack').detections.map((d) => d.ruleId);

const pairs: [string, string, string, string][] = [
  ['knex raw SQL', 'TAINT-SQL-INJECTION',
    'knex.raw(`SELECT * FROM u WHERE id = ${req.query.id}`);',
    "knex.raw('SELECT * FROM u WHERE id = ?', [req.query.id]);"],
  ['chained res.status().send() XSS', 'TAINT-REFLECTED-XSS',
    'res.status(404).send(`<h1>${req.query.q}</h1>`);',
    'res.status(404).send(`<h1>${escapeHtml(req.query.q)}</h1>`);'],
  ['template source injection', 'TAINT-DYNAMIC-CODE-EXEC',
    'const out = ejs.render(req.query.tpl);',
    "const out = ejs.render('<p><%= name %></p>', { name: req.query.name });"],
  ['res.download traversal', 'TAINT-PATH-TRAVERSAL',
    'res.download(req.query.file);',
    "res.download(req.query.file, 'report.txt', { root: '/srv/files' });"],
];

for (const [name, rule, unsafe, safe] of pairs) {
  test(name, () => {
    assert.ok(rules(unsafe).includes(rule), 'unsafe variant must be reported');
    assert.ok(!rules(safe).includes(rule), 'safe variant must not be reported');
  });
}

test('sendFile root option confines only when the root itself is fixed', () => {
  assert.ok(rules('res.sendFile(req.query.file, { root: req.query.dir });').includes('TAINT-PATH-TRAVERSAL'));
  assert.ok(!rules("res.sendFile(req.query.file, { root: '/srv/files' });").includes('TAINT-PATH-TRAVERSAL'));
});

test('a local load() beside a yaml filename is not YAML deserialization', () => {
  const unsafe = handler('load(req.query.doc);', "import { load } from 'js-yaml';");
  const mixed = handler('load(req.query.doc);', "import yaml, { load } from 'js-yaml';");
  const safe = handler('load(req.query.doc);', "import { load } from './store';\nconst CONFIG = 'config.yaml';");
  for (const [f, expected] of [[unsafe, true], [mixed, true], [safe, false]] as const) {
    assert.equal(runLayer2AstAnalysis([f], 'fullstack').detections.some((d) => d.ruleId === 'BE-UNSAFE-DESERIALIZATION'), expected);
    assert.equal(runLayer3SourceToSink([f], 'fullstack').detections.some((d) => d.ruleId === 'TAINT-UNSAFE-DESERIALIZATION'), expected);
  }
});

test('fine-grained GitHub tokens are detected and redacted', () => {
  // Assembled at runtime so this fixture is not itself a secret-shaped literal.
  const token = ['github', 'pat', 'A1b2C3d4E5'.repeat(4)].join('_');
  const found = runLayer1ConfigAndSecrets([file(`const t = "${token}";`)], 'fullstack').detections;
  assert.ok(found.some((d) => d.ruleId === 'SEC-GITHUB-TOKEN'));
  assert.ok(!JSON.stringify(found).includes(token));
  const safe = runLayer1ConfigAndSecrets([file('const t = process.env.GITHUB_TOKEN;')], 'fullstack').detections;
  assert.ok(!safe.some((d) => d.ruleId === 'SEC-GITHUB-TOKEN'));
});
