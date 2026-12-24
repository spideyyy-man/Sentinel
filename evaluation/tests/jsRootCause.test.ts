// One unsafe / safe pair per engine-level cause fixed in docs/why-not-100-js.md.
import test from 'node:test';
import assert from 'node:assert/strict';
import { runLayer3SourceToSink } from '../../server/engine/layer3SourceToSink';
import { runJsSecurityRules } from '../../server/engine/jsSecurityRules';

const files = (sources: Record<string, string>) => Object.entries(sources).map(([path, content]) => ({ path, content, size: Buffer.byteLength(content) }));
const found = (sources: Record<string, string>): string[] => [
  ...runLayer3SourceToSink(files(sources), 'fullstack').detections,
  ...runJsSecurityRules(files(sources), { backend: true, frontend: true }),
].map((d) => d.ruleId);

const express = "const express = require('express');\nconst app = express();\n";
const route = (body: string) => `${express}app.post('/x', async (req, res) => {\n  ${body}\n});\n`;
const nest = (body: string) => `import { Controller, Get } from '@nestjs/common';\n@Controller('items')\nexport class C {\n  @Get('one')\n  one() {\n    ${body}\n  }\n}\n`;

const cases: [string, string, Record<string, string>, Record<string, string>][] = [
  ['taint through push and join', 'TAINT-SQL-INJECTION',
    { 'src/routes/a.js': route("const sets = [];\n  Object.keys(req.body).forEach((k) => { sets.push(`${k} = 1`); });\n  await db.query('UPDATE t SET ' + sets.join(', '));") },
    { 'src/routes/a.js': route("const sets = [];\n  ['a'].forEach((k) => { sets.push(`${k} = 1`); });\n  await db.query('UPDATE t SET ' + sets.join(', '));") }],
  ['helper defined inside a server-only block, sqlite handle', 'TAINT-SQL-INJECTION',
    { 'lib/db.js': "const sqlite3 = require('sqlite3');\nif (typeof window === 'undefined') {\n  const run = (q) => db.all(q, () => {});\n  module.exports = { run };\n}\n", 'pages/api/u.js': "import { run } from '../../lib/db';\nexport default function handler(req, res) { run(`SELECT * FROM u WHERE n = '${req.query.n}'`); }\n" },
    { 'lib/db.js': "const sqlite3 = require('sqlite3');\nif (typeof window === 'undefined') {\n  const run = (q) => db.all(q, () => {});\n  module.exports = { run };\n}\n", 'pages/api/u.js': "import { run } from '../../lib/db';\nexport default function handler(req, res) { run('SELECT * FROM u'); }\n" }],
  ['graphql-js resolver arguments', 'TAINT-SQL-INJECTION',
    { 'src/gql/search.ts': 'export const Search = { args: { q: {} }, resolve: (_r: any, args: any) => db.query(`SELECT * FROM p WHERE t = \'${args.q}\'`) };' },
    { 'src/gql/search.ts': "export const Search = { args: { q: {} }, resolve: (_r: any, args: any) => db.query('SELECT * FROM p WHERE t = ?', [args.q]) };" }],
  ['path helper imported by name', 'TAINT-PATH-TRAVERSAL',
    { 'src/routes/a.js': `const { join } = require('path');\n${route("fs.readFileSync(join('/srv', req.body.name));")}` },
    { 'src/routes/a.js': `const { join } = require('path');\n${route("fs.readFileSync(join('/srv', 'fixed'));")}` }],
  ['HTTP client bound to another name', 'TAINT-SSRF',
    { 'src/routes/a.js': route("const web = require('axios');\n  await web.get(req.body.url);") },
    { 'src/routes/a.js': route("const web = require('left-pad');\n  await web.get(req.body.url);") }],
  ['secret in a NestJS return value', 'BE-ENV-EXPOSURE',
    { 'src/c.ts': nest('return { debug: { key: process.env.JWT_SECRET } };') },
    { 'src/c.ts': nest('return { version: process.env.APP_VERSION };') }],
  ['token without expiry', 'BE-JWT-NO-EXPIRY',
    { 'src/a.js': route('res.json(jwt.sign({ id: 1 }, key));') },
    { 'src/a.js': route("res.json(jwt.sign({ id: 1 }, key, { expiresIn: '1h' }));") }],
  ['session kept across login', 'BE-SESSION-FIXATION',
    { 'src/a.js': route('if (await check(req.body.password)) req.session.userId = 1;') },
    { 'src/a.js': route('if (await check(req.body.password)) req.session.regenerate(() => { req.session.userId = 1; });') }],
  ['password stored unhashed', 'BE-CLEARTEXT-PASSWORD',
    { 'src/a.js': route('await User.create({ password: req.body.password });') },
    { 'src/a.js': route('await User.create({ password: await bcrypt.hash(req.body.password, 12) });') }],
  ['session cookie never marked secure', 'BE-INSECURE-COOKIE',
    { 'src/a.js': "const session = require('express-session');\napp.use(session({ secret: s }));" },
    { 'src/a.js': "const session = require('express-session');\napp.use(session({ secret: s, cookie: { secure: true } }));" }],
  ['password read from a GET query', 'BE-PASSWORD-IN-QUERY',
    { 'src/a.js': "app.get('/login', (req, res) => check(req.query.password));" },
    { 'src/a.js': "app.post('/login', (req, res) => check(req.body.password));" }],
  ['user records from the native MongoDB driver, not another handler or a commented-out query', 'BE-USER-RECORD-EXPOSURE',
    { 'src/a.js': "app.get('/u', (req, res) => { db.collection('users').find({}).toArray((e, rows) => { res.json(rows); }); });" },
    { 'src/a.js': "app.get('/u', (req, res) => { db.collection('users').find({}).toArray((e, rows) => { count(rows); }); });\napp.get('/l', (req, res) => {\n  // db.collection('users').find({}).toArray()\n  db.collection('likes').find({}).toArray((e, rows) => { res.json(rows); });\n});" }],
  ['user record handed to a promise callback', 'BE-USER-RECORD-EXPOSURE',
    { 'src/a.js': "app.get('/u/:id', (req, res) => { db.user.findOne({ where: { id: req.params.id } }).then((user) => { res.json(user); }); });" },
    { 'src/a.js': "app.get('/b/:id', (req, res) => { db.beer.findOne({ where: { id: req.params.id } }).then((beer) => { res.json(beer); }); });" }],
  ['unescaped Nunjucks output', 'FE-RAW-HTML-TEMPLATE',
    { 'templates/a.html': '<p>{{ user.address | safe }}</p>' },
    { 'templates/a.html': '<p>{{ user.address }}</p>' }],
];

for (const [name, rule, unsafe, safe] of cases) {
  test(`${name}: reported`, () => assert.ok(found(unsafe).includes(rule), found(unsafe).join(',')));
  test(`${name}: safe form is quiet`, () => assert.ok(!found(safe).includes(rule)));
}

test('fastify reply.send(error) is its error handler, not a leak', () => {
  assert.ok(!found({ 'lib/a.js': 'function f(reply) { try { go() } catch (err) { reply.send(err) } }' }).includes('BE-ERROR-EXPOSURE'));
});
