import assert from 'node:assert/strict';
import test from 'node:test';
import { PythonLanguageAdapter } from '../../server/engine/adapters/pythonLanguageAdapter';
import { runJsSecurityRules } from '../../server/engine/jsSecurityRules';
import { runLayer2AstAnalysis } from '../../server/engine/layer2AstAnalyzer';
import type { IngestedFile } from '../../shared/types';

const file = (path: string, content: string) => ({ path, content, size: Buffer.byteLength(content) }) as IngestedFile;
const js = (source: string, rule: string, path = 'src/app.ts') =>
  runJsSecurityRules([file(path, source)], { backend: true, frontend: true }).filter((d) => d.ruleId === rule).length;
const py = async (source: string, cwe: RegExp) =>
  (await new PythonLanguageAdapter().analyze({ files: [file('app.py', source)], mode: 'fullstack' })).detections.filter((d) => cwe.test(d.cweId ?? "")).length;

const runLayer2 = async (source: string) =>
  runLayer2AstAnalysis([file('src/app.ts', source)], 'fullstack').detections.filter((d) => d.ruleId === 'BE-EXCESSIVE-USER-DATA').length;

const route = (body: string, head = '') => `const express = require('express');\nconst app = express();\n${head}\napp.post('/x', async (req, res) => {\n  ${body}\n});`;
const guarded = (inner: string) => route(`try { await run(); } catch (err) { ${inner} }`);
const nest = (body: string) => `@Controller('a')\nclass A {\n  @Get()\n  async list() {\n    ${body}\n  }\n}`;

const pairs: [string, string, string[], string[]][] = [
  ['error message to the client', 'BE-ERROR-EXPOSURE',
    [guarded('res.status(500).json({ message: err.message });'),
      guarded('res.status(500).send(err.original ? err.original.sqlMessage : err.message);'),
      guarded('res.send(err.toString());'),
      guarded('const out = { ok: false }; out.detail = err.message; res.json(out);'),
      guarded('res.render("error", { error: config.debug ? err : {} });'),
      guarded('ctx.response.body = err;'),
      guarded('req.flash("error", err.toString());'),
      route('users.create(req.body, function (data, error) { if (error) req.flash("error", error.toString()); });'),
      nest('try { return await this.s.all(); } catch (e) { return { error: (e as Error).message }; }'),
      nest('return { rows: [], sqlQuery: `SELECT * FROM users` };'),
      nest('try { return await this.s.all(); } catch (error) { return { success: false, error: error.message }; }'),
      nest('try { return await this.s.all(); } catch (e) { throw new InternalServerErrorException({ error: e.message }); }')],
    [guarded('logger.error(err); res.status(500).send("failed");'),
      guarded('if (err instanceof ValidationError) return res.status(400).json({ message: err.message }); res.sendStatus(500);'),
      guarded('res.status(500).json({ detail: process.env.NODE_ENV === "development" ? err.message : undefined });'),
      guarded('res.status(500).json({ error: "x", ...(isDev && { stack: err.stack }) });'),
      guarded('res.status(500).json({ error: err.message === "Invalid filter" ? err.message : "failed" });'),
      guarded('res.render("error", { error: req.app.get("env") === "development" ? err : {} });'),
      route('const { error } = schema.validate(req.body); if (error) return res.status(400).send(error.message);'),
      nest('try { return await this.s.all(); } catch (error) { throw new BadRequestException(error.message); }')]],
  ['process environment held in a variable', 'BE-ENV-EXPOSURE',
    [route('const info = { arch: process.arch, env: process.env }; res.send(info);'),
      '@Injectable()\nclass S {\n  info() { return { env: process.env }; }\n}'],
    [route('const info = { arch: process.arch, env: process.env.NODE_ENV }; res.send(info);'),
      route('res.render("map", { key: process.env.MAPS_API_KEY });'),
      'function spawnOptions() { return { env: process.env }; }']],
  ['account record returned', 'BE-USER-RECORD-EXPOSURE',
    [route('const user = await prisma.user.update({ where: { id }, data: { isAdmin: true } }); res.json({ ok: true, user: user });'),
      route('const saved = await db.save(); const result = {}; result.password = saved.password; res.send(result);'),
      route('db.collection("users").findOne({ name }, (e, result) => { const user = result; const token = jwt.sign({ user }, key); res.json({ token }); });'),
      route('const beers = await db.beer.findAll({ include: "users" }); res.json(beers);'),
      route('const rows = await db.query("SELECT u.id, u.password AS userPassword FROM orders o JOIN users u ON u.id = o.user_id"); res.json(rows);')],
    [route('const user = await prisma.user.update({ where: { id }, data: { a: 1 }, select: { id: true } }); res.json(user);'),
      route('const user = await User.create(req.body.fields); res.json(user);', 'userSchema.set("toJSON", { transform: (d, r) => { delete r.password; } });'),
      route('const beers = await db.beer.findAll({ include: "brand" }); res.json(beers);'),
      route('const beers = await db.beer.findAll({ include: "users" }); res.json({ count: beers.length });'),
      route('const rows = await db.query("SELECT COUNT(*) AS n, AVG(LENGTH(password)) AS avg FROM users"); res.json(rows);'),
      route('const rows = await db.query("SELECT u.password, r.name FROM users u JOIN roles r ON r.id = u.role WHERE u.email = ?", [e]); res.json({ ok: check(rows) });')]],
  ['account record followed to the client', 'BE-USER-RECORD-EXPOSURE',
    [route('const m = members.find((x) => x.name === req.body.name); res.json({ ok: true, member: m });', "const members = [{ name: 'a', password: 'b' }];"),
      route('const client = await db.clients.findOne({ mail }); if (await bcrypt.compare(req.body.password, client.password)) res.status(200).json({ client });'),
      "export const people = pgTable('people', { id: serial('id'), passwordHash: text('password_hash') });\nasync function current() { const rows = await db.select().from(people).where(eq(people.id, 1)).limit(1); return rows[0]; }\nexport async function GET() { const person = await current(); return Response.json(person); }",
      `const guard = (req, res, next) => { User.findOne({ where: { id: 1 } }).then((account) => { req.user = account; next(); }); };\napp.get('/me', guard, (req, res) => { res.json(req.user); });`,
      '@Entity()\nclass Person { @Column() password: string; }\n@Entity()\nclass Note { @ManyToOne(() => Person) writer: Person; }\nclass Notes { async all() { const rows = await repo.createQueryBuilder("n").leftJoinAndSelect("n.writer", "w").getMany(); return { rows }; } }'],
    [route('const m = members.find((x) => x.name === req.body.name); res.json({ name: m.name });', "const members = [{ name: 'a', password: 'b' }];"),
      route('const client = await db.clients.findOne({ mail }); if (await bcrypt.compare(req.body.password, client.password)) res.json({ id: client.id });'),
      route('const client = await db.clients.findOne({ mail }); const ok = await bcrypt.compare(req.body.password, client.password); res.json({ ...client, password: undefined });'),
      "export const people = pgTable('people', { id: serial('id'), passwordHash: text('password_hash') });\nexport async function GET() { const rows = await db.select({ id: people.id }).from(people); return Response.json(rows); }",
      `personSchema.methods.toJSON = function () { const o = this.toObject(); delete o.password; return o; };\nconst guard = (req, res, next) => { User.findOne({ where: { id: 1 } }).then((account) => { req.user = account; next(); }); };\napp.get('/me', guard, (req, res) => { res.json(req.user); });`,
      `const guard = (req, res, next) => { req.user = jwt.verify(req.cookies.t, key); next(); };\napp.get('/me', guard, (req, res) => { res.json(req.user); });`,
      '@Entity()\nclass Person { @Column({ select: false }) password: string; }\n@Entity()\nclass Note { @ManyToOne(() => Person) writer: Person; }\nclass Notes { async all() { const rows = await repo.createQueryBuilder("n").leftJoinAndSelect("n.writer", "w").getMany(); return { rows }; } }']],
  ['secrets in the log', 'BE-SENSITIVE-LOG',
    ["const conf = { host: 'h', password: process.env.DB_PASSWORD || '' };\nconsole.log(conf);",
      'function change(id, password) { const values = [password, id]; console.log(sql, values); }',
      'function send(token) { const link = `${base}/reset?token=${token}`; console.log(link); }'],
    ["const conf = { host: 'h', port: process.env.DB_PORT || 1 };\nconsole.log(conf);",
      'function change(id, password) { const values = [password, id]; run(values); }\nfunction rename(id, name) { const values = [name, id]; console.log(sql, values); }',
      'function send(page) { const link = `${base}/list?page=${page}`; console.log(link); }']],
  ['error page', 'BE-ERROR-EXPOSURE',
    ["app.use((err, req, res, next) => { res.status(500).render('oops', { error: err.stack }); });",
      "if (app.get('env') === 'production') {\n  app.use((err, req, res, next) => { res.render('oops', { error: err }); });\n}"],
    ["if (app.get('env') === 'development') {\n  app.use((err, req, res, next) => { res.render('oops', { error: err }); });\n}"]],
  ['secret in the URL', 'BE-PASSWORD-IN-QUERY',
    [route('const password = req.query.password; check(password);'),
      "@Controller('a')\nclass A {\n  @Get('secrets')\n  read(@Query('secret') secret?: string) { return secret; }\n}",
      route('res.redirect(`/home?token=${token}`);')],
    [route('const password = req.body.password; const q = req.query.q; check(password, q);'),
      "@Controller('a')\nclass A {\n  @Get()\n  read(@Query('page') page?: string) { return page; }\n}"]],
  ['account enumeration', 'BE-USER-ENUMERATION',
    [route('const u = await find(req.body.n); if (!u) return res.status(401).send("User not found"); if (!same(u)) return res.status(401).send("Incorrect password for " + u.name); res.end();'),
      route('const u = await find(req.body.n); if (!u) return res.status(401).json({ error: "Unknown email" }); if (!same(u)) return res.status(401).json({ error: "Wrong password" }); res.end();')],
    [route('const u = await find(req.body.n); if (!u || !same(u)) return res.status(401).send("Invalid username or password"); res.end();'),
      route('const u = await find(req.params.id); if (!u) return res.status(404).send("User not found"); res.json({ id: u.id });'),
      route('const u = await find(req.user.id); if (!u) return res.status(404).send("User not found"); if (!same(u)) return res.status(401).send("Current password is incorrect"); res.end();')]],
  ['debug interfaces', 'BE-DEBUG-INTERFACE',
    ['app.use("/graphql", graphqlHTTP({ schema, graphiql: true }));', 'new ApolloServer({ schema, playground: true, debug: true });',
      'app.listen(80, () => { if (process.env.NODE_ENV === undefined) process.env.NODE_ENV = "development"; });'],
    ['app.use("/graphql", graphqlHTTP({ schema, graphiql: process.env.NODE_ENV !== "production" }));', 'new ApolloServer({ schema, playground: false });',
      'const env = process.env.NODE_ENV || "development";']],
  ['project root served', 'BE-STATIC-ROOT',
    ["app.use(express.static('./'));", 'app.use(express.static(__dirname));'],
    ["app.use(express.static('./public'));", "app.use(express.static(path.join(__dirname, 'public')));"]],
  ['password stored in clear', 'BE-CLEARTEXT-PASSWORD',
    [route('await db.user.create({ email, password: req.query.password });'),
      route('const { password } = req.body; await this.prisma.user.create({ data: { password } });'),
      route('const user = await find(); user.password = req.body.password; await user.save();'),
      route('const user = await find(); if (user.password === req.body.password) res.send("ok");'),
      'db.run(`CREATE TABLE users (id INTEGER, username TEXT, password TEXT)`);',
      route('await pool.query("INSERT INTO users (username, password) VALUES ($1, $2)", [req.body.u, req.body.password]);'),
      route('await db.user.create({ password: req.body.password });', "const sum = require('crypto').createHash('sha1');"),
      route('const { password } = registerDto; await this.prisma.user.create({ data: { password } });'),
      route('const { name, password } = req.body; pool.query("SELECT id FROM people WHERE name = ? AND password = ?", [name, password], done);')],
    [route('const password = await bcrypt.hash(req.body.password, 12); await db.user.create({ password });', "const bcrypt = require('bcrypt');"),
      route('if (req.body.password === req.body.confirm) res.send("ok");'),
      route('await db.user.create({ password: req.body.password });', "userSchema.pre('save', hashIt);"),
      route('await userService.create({ password: req.body.password });'),
      route('await store.note.create({ password: req.body.password });', 'async function create(params) { const secret = await bcrypt.hash(params.password, 12); return insert(secret); }'),
      route('const { name, password } = req.body; const digest = await bcrypt.hash(password, 12); pool.query("SELECT id FROM people WHERE name = ? AND password = ?", [name, digest], done);'),
      route('const user = await find(); if (user.password === hash(req.body.password)) res.send("ok");'),
      "const bcrypt = require('bcrypt');\ndb.run(`CREATE TABLE users (id INTEGER, password TEXT)`);",
      'db.run(`CREATE TABLE users (id INTEGER, password_hash TEXT)`);']],
  ['card security code stored', 'BE-CARD-DATA-STORAGE',
    ['pool.query("INSERT INTO payments (card_number, cvv) VALUES ($1, $2)", [a, b]);', 'const s = new mongoose.Schema({ cc: [{ ccn: String, cvc: String }] });'],
    ['pool.query("INSERT INTO payments (card_last4, token) VALUES ($1, $2)", [a, b]);', 'const s = new mongoose.Schema({ cardLast4: String });']],
];

for (const [name, rule, vulnerable, safe] of pairs) {
  test(name, () => {
    for (const source of vulnerable) assert.ok(js(source, rule) >= 1, `missed: ${source}`);
    for (const source of safe) assert.equal(js(source, rule), 0, `flagged safe code: ${source}`);
  });
}

const flask = 'from flask import Flask, request, jsonify\napp = Flask(__name__)\n';
const handler = (body: string, head = '') => `${flask}${head}\n@app.route('/x')\ndef x():\n    try:\n        run()\n    except Exception as e:\n        ${body}\n    return 'ok'\n`;

test('python error detail reaches the client', async () => {
  for (const body of ["return jsonify({'error': str(e)}), 500", "return 'failed: {}'.format(e)", "return 'failed ' + str(e)", "return jsonify({'error': e.message})"]) {
    assert.equal(await py(handler(body), /CWE-209/), 1, body);
  }
  assert.equal(await py(handler("app.logger.exception(e)\n        return 'failed', 500"), /CWE-209/), 0);
  const resource = (value: string) => `from flask_restful import Resource\nclass A(Resource):\n    def post(self):\n        try:\n            run()\n        except Exception as e:\n            return {'message': ${value}}, 500\n`;
  assert.equal(await py(resource('str(e)'), /CWE-209/), 1);
  assert.equal(await py(resource("'failed'"), /CWE-209/), 0);
});

test('python password copied into a response', async () => {
  const view = (field: string) => `${flask}@app.route('/u')\ndef u():\n    user = User.query.first()\n    data = {}\n    data['${field}'] = user.${field}\n    return jsonify({'user': data})\n`;
  assert.equal(await py(view('password'), /CWE-200/), 1);
  assert.equal(await py(view('name'), /CWE-200/), 0);
});

test('whole account rows returned', async () => {
  const js = async (body: string) => runLayer2(`const express = require('express');\nconst app = express();\napp.get('/x', async (req, res) => {\n  ${body}\n});\n`);
  assert.equal(await js("const [row] = await run('SELECT * FROM users WHERE id = ?', [1]); res.json(row);"), 1);
  assert.equal(await js("pool.query('SELECT * FROM users', (err, rows) => { res.json({ rows }); });"), 1);
  assert.equal(await js("const [row] = await run('SELECT * FROM users WHERE id = ?', [1]); res.json({ name: row.name });"), 0);
  assert.equal(await js("const rows = await run('SELECT * FROM users'); if (rows.length) return res.json({ taken: true }); res.end();"), 0);

  const view = (lines: string[]) => `${flask}PASSWORD_COLUMN = 2\n@app.route('/u')\ndef u():\n${lines.map((l) => `    ${l}\n`).join('')}`;
  for (const [lines, expected] of [
    [["cur.execute('SELECT * FROM users')", 'rows = cur.fetchall()', "return jsonify({'rows': rows})"], 1],
    [["cur.execute('SELECT * FROM users')", 'rows = cur.fetchall()', "return jsonify({'n': len(rows)})"], 0],
    [["cur.execute('SELECT * FROM users')", 'cur.execute("SELECT id FROM notes")', 'rows = cur.fetchall()', "return jsonify({'rows': rows})"], 0],
    [['out = []', 'for p in people:', '    item = {}', "    item['password'] = p.password", '    out.append(item)', 'return jsonify(out)'], 1],
    [['return jsonify([dict(name=r[0], password=r[1]) for r in rows])'], 1],
    [['return jsonify([dict(name=r[0], email=r[1]) for r in rows])'], 0],
  ] as [string[], number][]) assert.equal(await py(view(lines), /CWE-200/), expected, lines.join('; '));
});

test('python password placed in a statement', async () => {
  const login = (body: string) => `${flask}@app.route('/l', methods=['POST'])\ndef l():\n    name, password = request.form['name'], request.form['password']\n    ${body}\n    return 'ok'\n`;
  assert.equal(await py(login(`q = "SELECT id FROM people WHERE name = '%s' AND password = '%s'" % (name, password)`), /CWE-256/), 1);
  assert.equal(await py(login(`db.execute("SELECT id FROM people WHERE name = '" + name + "' AND password = '" + request.form['password'] + "'")`), /CWE-256/), 1);
  assert.equal(await py(login(`db.execute("SELECT id FROM people WHERE name = '%s' AND password = '%s'" % (name, digest_of(password)))`), /CWE-256/), 0);
});

test('python password put in a token, and an error answered by send_error', async () => {
  const token = (claim: string) => `import jwt\ndef make(user, key):\n    return jwt.encode({'sub': user.id, ${claim}}, key, algorithm='HS256')\n`;
  assert.equal(await py(token("'password': user.password"), /CWE-200/), 1);
  assert.equal(await py(token("'name': user.name"), /CWE-200/), 0);
  const page = (failure: string) => `from http.server import BaseHTTPRequestHandler\nclass H(BaseHTTPRequestHandler):\n    def do_GET(self):\n        try:\n            page = build()\n        except Exception as e:\n            page = ${failure}\n            self.send_error(500, page)\n            return\n        self.wfile.write(page)\n`;
  assert.equal(await py(page('str(e)'), /CWE-209/), 1);
  assert.equal(await py(page("'failed'"), /CWE-209/), 0);
});

test('python one-time code in the log', async () => {
  const send = (name: string) => `def ${name}(phone, code):\n    print(f'sending {code} to {phone}')\n`;
  assert.equal(await py(send('send_reset_code'), /CWE-532/), 1);
  assert.equal(await py(send('show_country'), /CWE-532/), 0);
});

test('python flash messages and log lines', async () => {
  const text = (body: string, head = '') => handler(body, head);
  assert.equal(await py(`from flask import flash\n${text('flash(str(e))')}`, /CWE-209/), 1);
  assert.equal(await py(`from flask import flash\n${text("flash('failed')")}`, /CWE-209/), 0);
  const login = (first: string) => `import logging\n${flask}@app.route('/l')\ndef login():\n    u = find()\n    if not u:\n        logging.info('User not found')\n        return '${first}'\n    if not ok(u):\n        return 'Wrong password'\n    return 'ok'\n`;
  assert.equal(await py(login('Sign-in failed'), /CWE-204/), 0);
  assert.equal(await py(login('User not found'), /CWE-204/), 1);
});

test('python debug settings', async () => {
  const tornado = (on: string) => `import tornado.web\nclass App(tornado.web.Application):\n    def __init__(self):\n        settings = {"debug": ${on}}\n        super().__init__([], **settings)\n`;
  assert.equal(await py(tornado('True'), /CWE-489/), 1);
  assert.equal(await py(tornado('False'), /CWE-489/), 0);
  const config = (name: string) => `class ${name}:\n    DEBUG = True\n`;
  assert.equal(await py(config('Config'), /CWE-489/), 1);
  assert.equal(await py(config('DevelopmentConfig'), /CWE-489/), 0);
  const graphiql = (on: string) => `${flask}app.add_url_rule('/graphql', view_func=GraphQLView.as_view('g', schema=schema, graphiql=${on}))\n`;
  assert.equal(await py(graphiql('True'), /CWE-489/), 1);
  assert.equal(await py(graphiql('False'), /CWE-489/), 0);
});

test('python clear storage', async () => {
  const model = (head: string, column: string) => `${head}\nclass User(db.Model):\n    ${column} = db.Column(db.String(80))\n`;
  assert.equal(await py(model('', 'password'), /CWE-256/), 1);
  assert.equal(await py(model('from werkzeug.security import generate_password_hash\nh = generate_password_hash("a")', 'password'), /CWE-256/), 0);
  assert.equal(await py(model('', 'password_hash'), /CWE-256/), 0);
  assert.equal(await py('from django import forms\nclass LoginForm(forms.Form):\n    password = forms.CharField()\n', /CWE-256/), 0);
  assert.equal(await py(model('', 'cvv'), /CWE-312/), 1);
  assert.equal(await py('cur.execute("CREATE TABLE Users(Id INT, User TEXT, Password TEXT)")\n', /CWE-256/), 1);
});

test('python account enumeration', async () => {
  const login = (first: string, second: string) => `${flask}@app.route('/l')\ndef login():\n    u = find()\n    if not u:\n        return '${first}'\n    if not ok(u):\n        return '${second}'\n    return 'ok'\n`;
  assert.equal(await py(login('Username does not exist', 'Password is not correct for the given username.'), /CWE-204/), 1);
  assert.equal(await py(login('Invalid username or password', 'Invalid username or password'), /CWE-204/), 0);
});
