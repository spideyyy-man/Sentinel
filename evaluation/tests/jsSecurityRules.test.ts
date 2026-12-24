import test from 'node:test';
import assert from 'node:assert/strict';
import { runLayer1ConfigAndSecrets } from '../../server/engine/layer1ConfigSecrets';
import { runLayer2AstAnalysis } from '../../server/engine/layer2AstAnalyzer';

const file = (path: string, content: string) => ({ path, content, size: Buffer.byteLength(content) });
const rules = (path: string, content: string): string[] =>
  [
    ...runLayer1ConfigAndSecrets([file(path, content)], 'fullstack').detections,
    ...runLayer2AstAnalysis([file(path, content)], 'fullstack').detections,
  ].map((d) => d.ruleId);

const JS = 'src/routes/app.ts';
const app = (body: string) => `const express = require('express');\nconst app = express();\napp.get('/me', requireAuth, (req, res) => res.json({ ok: 1 }));\n${body}\n`;
const handler = (body: string) => app(`app.post('/x', requireAuth, async (req, res) => {\n  ${body}\n});`);

const pairs: [string, string, string, string][] = [
  ['BE-MISSING-AUTHZ', JS,
    app("app.delete('/notes/:id', async (req, res) => { await Note.deleteOne({ _id: req.params.id }); res.end(); });"),
    app("app.delete('/notes/:id', requireAuth, async (req, res) => { await Note.deleteOne({ _id: req.params.id }); res.end(); });")],
  ['BE-MISSING-AUTHZ', 'src/graphql/resolvers.js',
    'module.exports = { Mutation: { removeNote: (parent, args) => Note.deleteOne({ _id: args.id }) } };',
    'module.exports = { Mutation: { removeNote: (parent, args, context) => Note.deleteOne({ _id: args.id, owner: context.user.id }) } };'],
  ['BE-MASS-ASSIGNMENT', JS, handler('await new User(req.body).save();'), handler('await new User({ name: req.body.name }).save();')],
  ['BE-MASS-ASSIGNMENT', JS, handler('const data = req.body;\n  await Account.findByIdAndUpdate(req.params.id, data);'), handler('const hash = createHash("sha256").update(req.body);')],
  ['BE-MASS-ASSIGNMENT', JS, handler("await User.create({ name: 'a', role: req.body.role || 'user' });"), handler("const isAdmin = { role: req.body.role === 'admin' };")],
  ['BE-SENSITIVE-LOG', JS, handler("console.log('login', req.body.password);"), handler("console.log('password reset requested', !!req.body.password);")],
  ['BE-LOG-INJECTION', JS, handler("logger.info('user ' + req.body.name);"), handler("logger.info('user', { name: req.body.name });")],
  ['BE-ERROR-EXPOSURE', JS, handler('try { run(); } catch (err) { res.status(500).send(err); }'), handler("try { run(); } catch (err) { res.status(500).send('failed'); }")],
  ['BE-ENV-EXPOSURE', JS, handler('res.json(process.env);'), handler('res.json({ version: process.env.APP_VERSION });')],
  ['BE-USER-RECORD-EXPOSURE', JS,
    handler('const user = await User.findById(req.user.id);\n  res.json(user);'),
    handler("const user = await User.findById(req.user.id).select('-password');\n  res.json(user);")],
  ['BE-JWT-WEAK-OPTIONS', JS,
    "const opts = { algorithms: ['HS256', 'none'], ignoreExpiration: true };\njwt.verify(token, key, opts);",
    "const opts = { algorithms: ['HS256'] };\njwt.verify(token, key, opts);"],
  ['BE-REGEXP-INJECTION', JS, handler('const re = new RegExp(req.query.q);'), handler('const re = new RegExp(escapeRegExp(req.query.q));')],
  ['FE-RAW-HTML-TEMPLATE', 'src/Post.svelte', '<div>{@html body}</div>', '<div>{@html DOMPurify.sanitize(body)}</div>'],
  ['FE-RAW-HTML-TEMPLATE', 'views/index.html',
    "<script>\n  const name = location.hash.slice(1);\n  el.innerHTML = 'Hi ' + name;\n</script>",
    "<script>\n  const name = location.hash.slice(1);\n  el.textContent = 'Hi ' + name;\n</script>"],
  ['SEC-HARDCODED-CREDENTIAL', 'src/seed.js', "const users = [{ name: 'ops', password: 'changeme1' }];", "const fields = { password: 'Password', secretName: 'db-secret', apiKey: process.env.API_KEY };"],
  ['SEC-HARDCODED-CREDENTIAL', 'docker-compose.yml', 'environment:\n  - POSTGRES_PASSWORD=hunter22\n', 'environment:\n  - POSTGRES_PASSWORD=${DB_PASSWORD}\n'],
  ['SEC-HARDCODED-CREDENTIAL', 'app/crypto.py', "box = Fernet(b'q3J5cHRvZ3JhcGhpY2tleXZhbHVlMTIzNDU2Nzg5MDE=')\n", 'box = Fernet(key)\n'],
  ['BE-BOLA-IDOR', JS,
    "app.get('/orders/:id', async (req, res) => res.json(await Order.findById(req.params.id)));",
    "app.get('/products/:id', async (req, res) => res.json(await Product.findById(req.params.id)));"],
  ['BE-EXCESSIVE-USER-DATA', JS,
    "app.get('/u', async (req, res) => { const r = await db.query('SELECT * FROM users'); res.json(r.rows); });",
    "async function findByName(n) { return db.query('SELECT * FROM users WHERE name = $1', [n]); }"],
  ['BE-NOSQL-INJECTION', JS,
    "const mongoose = require('mongoose');\napp.post('/l', async (req, res) => User.findOne({ name: req.body.name }));",
    "const mongoose = require('mongoose');\napp.get('/l/:name', async (req, res) => User.findOne({ name: req.params.name }));"],
];

pairs.forEach(([rule, path, unsafe, safe], i) => {
  test(`${rule} #${i}`, () => {
    assert.ok(rules(path, unsafe).includes(rule), 'unsafe variant must be reported');
    assert.ok(!rules(path, safe).includes(rule), 'safe variant must not be reported');
  });
});

test('hardcoded credential evidence does not repeat the value', () => {
  const found = runLayer1ConfigAndSecrets([file('src/db.js', "const a = { password: 'zq81xy' };\nconst b = { password: 'mm42kp' };")], 'fullstack').detections;
  assert.equal(found.length, 2);
  assert.ok(!/zq81xy|mm42kp/.test(JSON.stringify(found)));
});
