import assert from 'node:assert/strict';
import test from 'node:test';
import { findHardcodedCredentials } from '../../server/engine/hardcodedCredentials';
import { runJsSecurityRules } from '../../server/engine/jsSecurityRules';
import { runLayer3SourceToSink } from '../../server/engine/layer3SourceToSink';

const files = (all: Record<string, string>) => Object.entries(all).map(([path, content]) => ({ path, content, size: Buffer.byteLength(content) }));
const flows = (all: Record<string, string>, rules: RegExp) => runLayer3SourceToSink(files(all), 'fullstack').detections.filter((d) => rules.test(d.ruleId)).map((d) => `${d.ruleId} ${d.file.split('/').pop()}:${d.line}`);
const HEAD = "const express=require('express');const app=express();const fs=require('fs');const path=require('path');const db=require('mysql').createConnection({});";
const post = (body: string, rules: RegExp) => flows({ 'server/app.js': `${HEAD}\napp.post('/x',(req,res)=>{ ${body} });` }, rules);

test('names of columns taken from the form', () => {
  const update = (fill: string) => post(`const u={}; ${fill} const c=Object.keys(u).map((f)=>\`\${f} = ?\`).join(', '); db.query(\`UPDATE t SET \${c} WHERE id=1\`);`, /SQL/);
  assert.equal(update('for(const [k,v] of Object.entries(req.body)){ u[k]=v; }').length, 1);
  assert.equal(update("for(const [k,v] of Object.entries(req.body)){ if(k!=='id'&&v){ u[k]=v; } }").length, 1);
  assert.deepEqual(update("for(const [k,v] of Object.entries(req.body)){ if(['a','b'].includes(k)) u[k]=v; }"), []);
  assert.deepEqual(update("for(const k of ['a','b']){ u[k]=req.body[k]; }"), []);
  assert.deepEqual(update('u.a=req.body.a;'), []);
  // The values are still the visitor's.
  assert.equal(post("const u={}; for(const k of ['a','b']){ u[k]=req.body[k]; } db.query('SELECT * FROM t WHERE n='+u.a);", /SQL/).length, 1);
});

test('Object.fromEntries over our own list of names', () => {
  const build = (entries: string) => post(`const u=Object.fromEntries(${entries}); const c=Object.keys(u).map((k)=>k+' = ?').join(', '); db.query('UPDATE t SET '+c+' WHERE id=1');`, /SQL/);
  assert.deepEqual(build("['a','b'].map((f)=>[f, req.body[f]])"), []);
});

test('a normalised path that may not start with ..', () => {
  const write = (check: string) => post(`const rel=path.posix.normalize(String(req.body.name)); ${check} fs.writeFileSync(path.join('/data', rel), 'x');`, /PATH/);
  assert.equal(write('').length, 1);
  assert.deepEqual(write("if(rel.startsWith('../') || rel === '..') throw new Error('no');"), []);
});

test('back to the page the visitor came from', () => {
  assert.deepEqual(post("res.redirect(req.get('Referrer') || '/');", /REDIRECT/), []);
  assert.equal(post("res.redirect(req.query.next);", /REDIRECT/).length, 1);
});

test('text inside a parsed XML document', () => {
  assert.equal(flows({ 'server/app.js': `${HEAD}const libxmljs=require('libxmljs');\napp.post('/x',(req,res)=>{ const doc=libxmljs.parseXmlString(req.body.xml); const n=doc.root().childNodes()[1].text(); db.query("SELECT * FROM t WHERE n='"+n+"'"); });` }, /SQL/).length, 1);
});

test('a typed password written into SQL', () => {
  const rules = (code: string) => runJsSecurityRules(files({ 'server/users.js': code }), { backend: true, frontend: false }).filter((d) => d.ruleId === 'BE-CLEARTEXT-PASSWORD').length;
  const login = (value: string) => `${HEAD}\napp.post('/login',(req,res)=>{ const { name, password }=req.body; db.query(\`SELECT * FROM users WHERE name='\${name}' AND password='\${${value}}'\`, ()=>res.end()); });`;
  assert.equal(rules(login('password')), 1);
  assert.equal(rules(login('hashPassword(password)')), 0);
  assert.equal(rules(`${HEAD}\nfunction add(user){ return db.query("INSERT INTO users (name, password) VALUES ('" + user.name + "', '" + user.pass + "')"); }`), 1);
  assert.equal(rules(`${HEAD}\nfunction add(user){ return db.query("INSERT INTO passengers (name) VALUES ('" + user.passenger + "')"); }`), 0);
});

test('the model refuses strangers itself', () => {
  const app = (check: string) => ({
    'server/app.js': "const express=require('express');const app=express();const Job=require('./job');const auth=require('./auth');\napp.delete('/jobs/:id',auth,async (req,res)=>{ await Job.remove(req.user, req.params.id); res.end(); });",
    'server/auth.js': "const jwt=require('jsonwebtoken');\nmodule.exports=(req,res,next)=>{ try{ req.user=jwt.verify(req.headers.authorization, process.env.KEY); next(); }catch(e){ res.status(401).end(); } };",
    'server/job.js': `const db=require('./db');const Job={};\nasync function mayManage(user,id){ ${check} }\nJob.remove=async (user,id)=>{ await mayManage(user,id); await db.query('DELETE FROM jobs WHERE id = ?',[id]); };\nmodule.exports=Job;`,
  });
  const idor = /IDOR/;
  assert.equal(flows(app("if(!user) throw new AccessDeniedError('sign in');"), idor).length, 1);
  assert.deepEqual(flows(app("const own=await db.query('SELECT id FROM jobs WHERE id=? AND user=?',[id,user.name]); if(own.length!==1) throw new AccessDeniedError('not yours');"), idor), []);
});

test('Remix: signed in is asked, whose record is not', () => {
  const route = (body: string) => flows({
    'package.json': '{"dependencies":{"@remix-run/node":"2"}}',
    'app/auth.server.ts': "import { redirect } from '@remix-run/node';\nimport { db } from './db.server';\nexport async function requireUser(request){ const id = await getUserId(request); if(!id) throw redirect('/login'); return db.prepare('SELECT * FROM users WHERE id = ?').get(id); }",
    'app/db.server.ts': "import Database from 'better-sqlite3';\nexport const db = new Database('x.db');\ndb.exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, password TEXT); CREATE TABLE expenses (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), amount REAL)`);",
    'app/routes/expenses.$id.tsx': `import { json } from '@remix-run/node';\nimport { requireUser } from '~/auth.server';\nimport { db } from '~/db.server';\nexport async function loader({ request, params }){ ${body} }`,
  }, /AUTHZ|IDOR/);
  assert.notDeepEqual(route("await requireUser(request); const e = db.prepare('SELECT * FROM expenses WHERE id = ?').get(params.id); return json({ e });"), []);
  assert.deepEqual(route("const user = await requireUser(request); const e = db.prepare('SELECT * FROM expenses WHERE id = ? AND user_id = ?').get(params.id, user.id); return json({ e });"), []);
});

test('Nuxt: a helper that is handed the event asks for the sign-in', () => {
  const app = (line: string) => flows({
    'package.json': '{"dependencies":{"nuxt":"3"}}',
    'prisma/schema.prisma': 'model User {\n  id String @id\n  email String\n  password String\n}\nmodel Note {\n  id String @id\n  userId String\n  body String\n}\n',
    'server/api/notes/index.get.ts': "import { requireAuth } from '#guard';\nexport default defineEventHandler(async (event) => { const user = await requireAuth(event); return prisma.note.findMany({ where: { userId: user.id } }); });",
    'server/api/notes/index.post.ts': `import { requireAuth } from '#guard';\nexport default defineEventHandler(async (event) => { ${line} const body = await readBody(event); return prisma.note.create({ data: { userId: user.id, body: body.body } }); });`,
    'server/api/admin/stats.get.ts': "import { requireAdmin } from '#guard';\nexport default defineEventHandler(async (event) => { await requireAdmin(event); return prisma.note.count(); });",
  }, /AUTHZ|IDOR/);
  assert.deepEqual(app('const user = await requireAuth(event, ["notes:write"]);'), []);
});

test('the text of a database error in a Next.js answer', () => {
  const route = (query: string, answer: string) => runJsSecurityRules(files({ 'src/app/api/p/route.ts': `import { NextResponse } from 'next/server';\nimport { pool } from '../db';\nexport async function GET(){ try { ${query} } catch (err) { ${answer} } }` }), { backend: true, frontend: false }).filter((d) => d.ruleId === 'BE-ERROR-EXPOSURE').length;
  const sql = "const { rows } = await pool.query('SELECT 1'); return NextResponse.json({ rows });";
  assert.ok(route(sql, 'return NextResponse.json({ error: err.message }, { status: 500 });') > 0);
  assert.ok(route(sql, 'const message = err instanceof Error ? err.message : String(err); return NextResponse.json({ error: message }, { status: 500 });') > 0);
  assert.equal(route(sql, "console.error(err); return NextResponse.json({ error: 'failed' }, { status: 500 });"), 0);
  // The address, and a tool that is run: neither is a database.
  assert.equal(route("await executor.execute({ job }); return NextResponse.json(plan(c.req.query('path')));", 'return NextResponse.json({ error: err.message }, { status: 400 });'), 0);
  assert.equal(route('return NextResponse.json(plan());', 'return NextResponse.json({ error: err.message }, { status: 400 });'), 0);
});

test('a bearer token is checked, whose order it is is not', () => {
  const route = (where: string, values: string) => flows({
    'db/init.sql': 'CREATE TABLE users (id serial PRIMARY KEY, username text, password text);\nCREATE TABLE orders (id serial PRIMARY KEY, owner_id integer REFERENCES users(id), item text, total numeric);',
    'src/app/api/login/route.ts': "import { pool } from '../../../lib/db';\nexport async function POST(req: Request) { const { username, password } = await req.json(); const { rows } = await pool.query('SELECT id FROM users WHERE username = $1 AND password = $2', [username, password]); return Response.json({ ok: rows.length > 0 }); }",
    'src/app/api/orders/[id]/route.ts': `import { pool } from '../../../../lib/db';\nexport async function GET(req: Request, ctx: { params: Promise<{ id: string }> }) {\n  const token = req.headers.get('authorization')?.slice(7);\n  ${where}\n  const { id } = await ctx.params;\n  const { rows } = await pool.query(${values});\n  return Response.json({ order: rows[0] });\n}`,
  }, /AUTHZ|IDOR/).length;
  assert.equal(route('if (!token || !verifyBearer(token)) return Response.json({}, { status: 401 });', "'SELECT id, owner_id, item, total FROM orders WHERE id = $1', [Number(id)]"), 1);
  assert.equal(route('const me = verifyBearer(token); if (!me) return Response.json({}, { status: 401 });', "'SELECT id, item FROM orders WHERE id = $1 AND owner_id = $2', [Number(id), me.id]"), 0);
});

test('a page with several holes names the lines the text goes into', () => {
  const d = runLayer3SourceToSink(files({ 'server/app.js': `${HEAD}\napp.get('/s',(req,res)=>{ const term=req.query.term; res.send(\`\n<h1>Find</h1>\n<p>words</p>\n<p>more</p>\n<input value="\${term}">\`); });` }), 'fullstack').detections.filter((x) => x.ruleId === 'TAINT-REFLECTED-XSS');
  assert.equal(d.length, 1);
  assert.deepEqual(d[0].additionalEvidence?.map((e) => e.line), [6]);
});

const js = (all: Record<string, string>, rule: string) => runJsSecurityRules(files(all), { backend: true, frontend: false }).filter((d) => d.ruleId === rule).map((d) => { assert.ok(d.references && d.title, `${rule} is not in the rule list`); return d.line; });

test('reset tokens anybody can compute, or that never run out', () => {
  const make = (value: string) => js({ 'server/auth.js': `const crypto = require('crypto');\nexports.createResetToken = (email) => {\n  const token = crypto\n    .createHash('md5').update(${value}).digest('hex');\n  db.prepare('INSERT INTO password_resets (email, token) VALUES (?, ?)').run(email, token);\n  return token;\n};` }, 'BE-INSECURE-RANDOM').length;
  assert.equal(make("email + 'reset-2024'"), 1);
  assert.equal(make("email + crypto.randomBytes(16).toString('hex')"), 0);
  assert.equal(make('rawToken'), 0);
  const check = (body: string, order = '') => js({ 'server/auth.js': `exports.validateResetToken = (token) => {\n  const row = db.prepare("SELECT * FROM password_resets WHERE token = ?${order}").get(token);\n  ${body}\n};` }, 'BE-RESET-TOKEN-NEVER-EXPIRES').length;
  assert.equal(check('return row || null;', ' ORDER BY created_at DESC LIMIT 1'), 1);
  assert.equal(check('return row && Date.now() - row.created_at < 3600000 ? row : null;'), 0);
});

test('form fields that become columns set any column', () => {
  const update = (inside: string) => js({ 'app/routes/profile.ts': `export async function action({ request }) {\n  const form = await request.formData();\n  const fields = {};\n  for (const [key, value] of form.entries()) { ${inside} }\n  const set = Object.keys(fields).map((f) => f + ' = ?').join(', ');\n  db.prepare(\`UPDATE users SET \${set} WHERE id = ?\`).run(...Object.values(fields), 1);\n}` }, 'BE-MASS-ASSIGNMENT').length;
  assert.equal(update("if (key !== 'intent') fields[key] = value;"), 1);
  assert.equal(update('if (ALLOWED.includes(key)) fields[key] = value;'), 0);
});

test('accounts with a fixed password made in code', () => {
  const found = (code: string) => findHardcodedCredentials(files({ 'server/db.js': code })[0], new Set()).length;
  assert.equal(found("const insertUser = db.prepare('INSERT INTO users (email, password_hash) VALUES (?, ?)');\ninsertUser.run('admin@shop.io', pw('admin123'), 'admin');"), 1);
  assert.equal(found("insertUser.run(user.email, pw(user.password));"), 0);
  assert.equal(found("const a = new User('carol', 'qwerty', 'Carol');\nawait a.create();"), 1);
  assert.equal(found("const a = new User('Carol', 'Danvers', 'x');\nawait a.create();"), 0);
});

test('one handler for several request methods is several routes', () => {
  const page = (get: string) => flows({
    'src/lib/db.ts': "import Database from 'better-sqlite3';\nconst db = new Database('x.db');\ndb.exec(`CREATE TABLE accounts (id INTEGER PRIMARY KEY, username TEXT, password TEXT); CREATE TABLE drafts (id INTEGER PRIMARY KEY, uuid TEXT, content TEXT, author_id INTEGER REFERENCES accounts(id))`);\nexport default db;".replace(/\\`/g, '`'),
    'src/lib/auth.ts': "import jwt from 'jsonwebtoken';\nexport const getUserFromRequest = (req) => jwt.verify(req.cookies.token, process.env.KEY);",
    'src/pages/api/drafts/[uuid].ts': `import db from '../../../lib/db';\nimport { getUserFromRequest } from '../../../lib/auth';\nexport default function handler(req, res) {\n  const { uuid } = req.query;\n  if (req.method === 'GET') {\n    ${get}\n    const draft = db.prepare('SELECT * FROM drafts WHERE uuid = ?').get(uuid);\n    return res.status(200).json(draft);\n  } else if (req.method === 'DELETE') {\n    const user = getUserFromRequest(req);\n    if (!user) return res.status(401).end();\n    const own = db.prepare('SELECT author_id FROM drafts WHERE uuid = ?').get(uuid);\n    if (own.author_id !== user.id) return res.status(403).end();\n    db.prepare('DELETE FROM drafts WHERE uuid = ?').run(uuid);\n    return res.end();\n  }\n}`,
  }, /AUTHZ|IDOR/).length;
  assert.equal(page(''), 1);
  assert.equal(page("const user = getUserFromRequest(req); if (!user) return res.status(401).end(); const mine = db.prepare('SELECT author_id FROM drafts WHERE uuid = ?').get(uuid); if (mine.author_id !== user.id) return res.status(403).end();"), 0);
});

test('what the sign-in helper reads is not what the route sends', () => {
  const route = (answer: string) => flows({
    'db/init.sql': 'CREATE TABLE users (id serial PRIMARY KEY, email text, password text, api_key text);\nCREATE TABLE notes (id serial PRIMARY KEY, user_id integer REFERENCES users(id), body text);',
    'src/lib/login.ts': "import { compare } from 'bcryptjs';\nexport const checkLogin = (user, password) => compare(password, user.password);",
    'src/lib/api-auth.ts': "import { db } from './db';\nexport async function getAuthenticatedUser(request) { const key = request.headers.get('x-api-key'); return db.query('SELECT * FROM users WHERE api_key = $1', [key]); }",
    'src/app/api/overview/route.ts': `import { NextResponse } from 'next/server';\nimport { db } from '@/lib/db';\nimport { getAuthenticatedUser } from '@/lib/api-auth';\nexport async function GET(request) {\n  const user = await getAuthenticatedUser(request);\n  if (!user) return NextResponse.json({ error: 'no' }, { status: 401 });\n  ${answer}\n}`,
  }, /IDOR/).length;
  assert.equal(route('const spec = getApiDocs();\n  return NextResponse.json(spec);'), 0);
  assert.equal(route("const { rows } = await db.query('SELECT * FROM users');\n  return NextResponse.json(rows);"), 1);
});

test('a guard that only asks whether the login header is there', () => {
  const guard = (body: string) => js({ 'server/auth.js': `const jwt = require('jsonwebtoken');\nmodule.exports.guard = (req, res, next) => {\n  ${body}\n};` }, 'BE-HEADER-PRESENCE-AUTH').length;
  assert.equal(guard("if (!req.headers.authorization) return res.status(401).end();\n  next();"), 1);
  assert.equal(guard("const token = req.headers['x-access-token'];\n  if (!token) { return res.sendStatus(401); }\n  next();"), 1);
  assert.equal(guard("const token = req.headers.authorization;\n  if (!token) return res.sendStatus(401);\n  req.user = jwt.verify(token, process.env.KEY);\n  next();"), 0);
  assert.equal(guard("if (!req.headers.authorization) return res.sendStatus(401);\n  if (!check(req)) return res.sendStatus(403);\n  next();"), 0);
  assert.equal(guard("if (req.headers.authorization !== process.env.KEY) return res.sendStatus(401);\n  next();"), 0);
});

test('jQuery writes a reply into the page', () => {
  const page = (cell: string, head = '') => runJsSecurityRules(files({ 'static/list.js': `${head}$.ajax({ url: '/contacts', success: (reply) => {\n  var rows = '';\n  for (var i = 0; i < reply.length; i++) { rows += '<tr><td>' + ${cell} + '</td></tr>'; }\n  $('#list').html(rows);\n} });` }), { backend: false, frontend: true }).filter((d) => /HTML|XSS/.test(d.ruleId)).length;
  assert.equal(page('reply[i].name'), 1);
  assert.equal(page('escapeHtml(reply[i].name)'), 0);
  assert.equal(page('reply.length'), 0);
  assert.equal(page('reply[i].name', '/*! list plugin */ '), 0);
});

const DB = "export const users = [{ id: 1, username: 'admin', password: 'admin123', ssn: '111' }];\nexport const SECRETS = { JWT_SECRET: 'abc-def-ghi' };\nexport const cities = [{ id: 1, name: 'Rome' }];";
test('accounts and secrets kept in a source file and sent whole', () => {
  const sent = (answer: string, rule: string) => js({ 'lib/db.ts': DB, 'app/api/x/route.ts': `import { NextResponse } from 'next/server';\nimport { users, SECRETS, cities } from '@/lib/db';\nexport async function GET(req) {\n  const u = users.find((x) => x.password === 'a');\n  return NextResponse.json(${answer});\n}` }, rule).length;
  assert.equal(sent('{ count: users.length, users }', 'BE-USER-RECORD-EXPOSURE'), 1);
  assert.equal(sent('{ ok: true, user: u }', 'BE-USER-RECORD-EXPOSURE'), 1);
  assert.equal(sent('SECRETS', 'BE-ENV-EXPOSURE'), 1);
  assert.equal(sent('{ count: users.length, name: u.username }', 'BE-USER-RECORD-EXPOSURE'), 0);
  assert.equal(sent('cities', 'BE-USER-RECORD-EXPOSURE'), 0);
  assert.equal(sent('cities', 'BE-CLEARTEXT-PASSWORD'), 1);
});

test('a page that shows the private fields of whoever the address names', () => {
  const page = (field: string, first = '') => js({ 'lib/db.ts': DB, 'app/profile/[id]/page.tsx': `import { users } from '@/lib/db';\nexport default function Page({ params }) {\n  ${first}\n  const user = users.find((u) => u.id === Number(params.id));\n  return <p>{user.${field}}</p>;\n}` }, 'BE-OPEN-PROFILE-PAGE').length;
  assert.equal(page('ssn'), 1);
  assert.equal(page('username'), 0);
  assert.equal(page('ssn', 'const session = getSession(); if (!session) redirect("/login");'), 0);
});

test('a token header that says no signature, and a password under another name in the address', () => {
  const login = (alg: string, use: string) => ({ 'app/api/login/route.ts': `export async function GET(req) {\n  const p = req.nextUrl.searchParams.get('p') ?? '';\n  const head = Buffer.from(JSON.stringify({ alg: '${alg}', typ: 'JWT' })).toString('base64url');\n  return Response.json(${use});\n}` });
  assert.equal(js(login('none', 'find(p)'), 'BE-UNSIGNED-TOKEN').length, 1);
  assert.equal(js(login('HS256', 'find(p)'), 'BE-UNSIGNED-TOKEN').length, 0);
  assert.equal(js(login('HS256', 'users.some((x) => x.password === p)'), 'BE-PASSWORD-IN-QUERY').length, 1);
  assert.equal(js(login('HS256', 'users.slice(p)'), 'BE-PASSWORD-IN-QUERY').length, 0);
});

test('whole rows of the users table in a login answer', () => {
  const login = (columns: string) => js({ 'server/index.js': `const express = require('express'); const app = express();\napp.post('/login', (req, res) => {\n  const { username, password } = req.body;\n  const query = 'SELECT ${columns} FROM users WHERE username = ? AND password = ?';\n  db.query(query, [username, password], (err, result) => { res.send({ result }); });\n});` }, 'BE-USER-RECORD-EXPOSURE').length;
  assert.equal(login('*'), 1);
  assert.equal(login('id, username'), 0);
});

test('the whole request body in the log, by way of an object', () => {
  const logger = (value: string) => js({ 'server/logger.js': `const log = require('pino')();\nmodule.exports.logReq = (title, req) => {\n  const data = {};\n  data.body = ${value};\n  log.info(data, title);\n};` }, 'BE-SENSITIVE-LOG').length;
  assert.equal(logger('req.body'), 1);
  assert.equal(logger('req.path'), 0);
});

test('a validator that can be kept busy', () => {
  const rule = (pattern: string) => js({ 'server/validators.js': `const { check } = require('express-validator');\nmodule.exports = [check('mail').matches(${pattern})];` }, 'BE-SLOW-VALIDATOR').length;
  assert.equal(rule('/^([a-z0-9])(([\\-.]|[_]+)?([a-z0-9]+))*@[a-z]+$/'), 1);
  assert.equal(rule('/^[a-z0-9]+(\\.[a-z0-9]+)*@[a-z]+$/'), 0);
});

const lines = (all: Record<string, string>, rule: string) => js(all, rule).length;

test('CORS headers written by hand', () => {
  const api = (body: string, credentials = "res.setHeader('Access-Control-Allow-Credentials', 'true');") => lines({ 'server/app.js': `const app = require('express')();\napp.use((req, res, next) => {\n  const origin = req.headers.origin;\n  ${body}\n  ${credentials}\n  next();\n});` }, 'BE-CORS-ANY-ORIGIN');
  const send = "res.setHeader('Access-Control-Allow-Origin', origin);";
  assert.equal(api(send), 1);
  assert.equal(api(`if (origin) { ${send} }`), 1);
  assert.equal(api("res.header('Access-Control-Allow-Origin', req.get('Origin') || '*');"), 1);
  assert.equal(api(`if (ALLOWED.includes(origin)) { ${send} }`), 0);
  assert.equal(api(`const known = ALLOWED.has(origin); if (!known) return res.sendStatus(403); ${send}`), 0);
  assert.equal(api(send, ''), 0);
  assert.equal(lines({ 'lib/cors.ts': "export function corsHeaders(origin: string) {\n  return new Headers({ 'Access-Control-Allow-Origin': origin, 'Access-Control-Allow-Credentials': 'true' });\n}" }, 'BE-CORS-ANY-ORIGIN'), 0, 'the caller checks');
});

test('CORS packages that take every origin', () => {
  const nest = (options: string) => lines({ 'src/main.ts': `async function start() {\n  const app = await NestFactory.create(AppModule);\n  app.enableCors(${options});\n}` }, 'BE-CORS-ANY-ORIGIN');
  assert.equal(nest('{ origin: true, credentials: true }'), 1);
  assert.equal(nest('{ origin: (origin, cb) => cb(null, true), credentials: true }'), 1);
  assert.equal(nest("{ origin: 'https://app.example.com', credentials: true }"), 0);
  assert.equal(nest('{ origin: (origin, cb) => cb(null, ALLOWED.has(origin)), credentials: true }'), 0);
  assert.equal(nest('{ origin: (origin, cb) => { if (ALLOWED.has(origin)) cb(null, true); else cb(new Error("no")); }, credentials: true }'), 0);
});

test('an origin compared by a part of its text', () => {
  const check = (test: string, before = '') => lines({ 'server/cors.js': `${before}\nconst allowed = (origin) => { if (${test}) return origin; return null; };\nmodule.exports = cors({ origin: allowed, credentials: true });` }, 'BE-CORS-WEAK-ORIGIN-CHECK');
  assert.equal(check("origin.includes('example.com')"), 1);
  assert.equal(check("origin.endsWith('example.com')"), 1);
  assert.equal(check("origin.startsWith('https://example.com')"), 1);
  assert.equal(check('/example.com/.test(origin)'), 1);
  assert.equal(check('list.includes(origin)', "const list = ['https://example.com', 'null'];"), 1);
  assert.equal(check("origin.endsWith('.example.com')"), 0);
  assert.equal(check("origin === 'https://example.com'"), 0);
  assert.equal(check('/^https:\\/\\/([a-z0-9-]+\\.)?example\\.com$/.test(origin)'), 0);
  assert.equal(check('list.includes(origin)', "const list = ['https://example.com'];"), 0);
});

test('passwords kept as typed, by way of a named statement, an ORM lookup or a model', () => {
  const app = (body: string) => lines({ 'server/users.js': `const { username, password } = req.body;\n${body}` }, 'BE-CLEARTEXT-PASSWORD');
  assert.equal(app("const sql = 'INSERT INTO users (name, password) VALUES (?, ?)';\ndb.query(sql, [username, password]);"), 1);
  assert.equal(app('User.findOne({ where: { username, password } });'), 1);
  assert.equal(app('manager.findOne(User, { id: username, password: input.password });'), 1);
  assert.equal(app("const sql = 'INSERT INTO visits (name, page) VALUES (?, ?)';\ndb.query(sql, [username, page]);"), 0);
  assert.equal(app('const digest = await bcrypt.hash(password, 12);\nUser.create({ username, password: digest });'), 0);
  const model = (more: string) => lines({ 'models/user.js': "module.exports = db.define('user', { name: DataTypes.STRING, password: { type: DataTypes.STRING } });", 'server/app.js': more }, 'BE-CLEARTEXT-PASSWORD');
  assert.equal(model('start();'), 1);
  assert.equal(model("const bcrypt = require('bcrypt');"), 0);
});

test('keys with a published default, and private files in a served folder', () => {
  const settings = (rule: string) => lines({ 'src/config.ts': `import * as Joi from 'joi';\nexport const schema = Joi.object({ ACCESS_TOKEN_SECRET: ${rule}, PORT: Joi.number().default(3000) });` }, 'BE-SECRET-DEFAULT');
  assert.equal(settings("Joi.string().default('ChangeMe!')"), 1);
  assert.equal(settings('Joi.string().required()'), 0);
  const copy = (folder: string) => lines({ 'server/app.js': `app.use('/files', express.static(path.join(__dirname, 'files')));\nfs.copyFileSync(DB, path.join(__dirname, '${folder}', 'shop.db'));` }, 'BE-PRIVATE-FILE-SERVED');
  assert.equal(copy('files'), 1);
  assert.equal(copy('private'), 0);
  assert.equal(lines({ 'server/app.js': "app.get('/.env', (req, res) => res.sendFile(path.join(__dirname, '.env')));" }, 'BE-PRIVATE-FILE-SERVED'), 1);
  assert.equal(lines({ 'server/app.js': "app.use(session({ secret: 'my_secret_key' }));", }, 'SEC-HARDCODED-CREDENTIAL'), 0, 'not express-session');
  assert.equal(lines({ 'server/app.js': "const session = require('express-session');\napp.use(session({ secret: 'my_secret_key' }));", }, 'SEC-HARDCODED-CREDENTIAL'), 1);
  assert.equal(lines({ 'server/app.js': "const session = require('express-session');\napp.use(session({ secret: process.env.SESSION_SECRET }));", }, 'SEC-HARDCODED-CREDENTIAL'), 0);
});

test('a random helper used for tokens in another file, and a whole user in a token', () => {
  const helper = (use: string) => lines({ 'utils.js': "module.exports = {\n  makeId: function (n) {\n    let out = '';\n    for (let i = 0; i < n; i++) out += CHARS[Math.floor(Math.random() * 62)];\n    return out;\n  }\n};", 'models/user.js': use }, 'BE-INSECURE-RANDOM');
  assert.equal(helper('user.resetToken = utils.makeId(16);'), 1);
  assert.equal(helper('row.color = utils.makeId(16);'), 0);
  const token = (what: string) => lines({ 'server/auth.js': `const token = jwt.sign(${what}, key, { expiresIn: '1h' });` }, 'BE-USER-RECORD-EXPOSURE');
  assert.equal(token('user.toJSON()'), 1);
  assert.equal(token('{ id: user.id }'), 0);
});

test('an object where the finder expects an address', () => {
  const find = (inside: string, more = '') => lines({ 'models/user.js': `const mongoose = require('mongoose');${more}\nuser.statics.findByEmail = async function (email) {\n  return this.findOne({ ${inside} });\n};`, 'server/auth.js': 'const found = await User.findByEmail(req.body.email);' }, 'BE-NOSQL-OBJECT-INPUT');
  assert.equal(find('email'), 1);
  assert.equal(find('email: String(email)'), 0);
  assert.equal(find('email', "\nmongoose.set('sanitizeFilter', true);"), 0);
});

test('a link whose address comes from the query', () => {
  const page = (value: string, before = '') => lines({ 'views/form.hbs': '<a href="{{returnTo}}">Back</a>', 'server/form.js': `app.get('/new', (req, res) => { ${before} res.render('form', { returnTo: ${value} }); });` }, 'FE-LINK-FROM-QUERY');
  assert.equal(page("req.query.returnTo || '/'"), 1);
  assert.equal(page("'/list'"), 0);
  assert.equal(page('req.query.returnTo', "if (!req.query.returnTo.startsWith('/')) return res.sendStatus(400);"), 0);
});

test('details of the server on an open status page', () => {
  const page = (fields: string, before = '') => lines({ 'app/api/status/route.ts': `import os from 'os';\nexport async function GET(req) {\n  ${before}\n  const system = { ${fields} };\n  return Response.json({ system });\n}` }, 'BE-HOST-DETAILS');
  const all = 'host: os.hostname(), net: os.networkInterfaces(), user: os.userInfo(), release: os.release()';
  assert.equal(page(all), 1);
  assert.equal(page('uptime: os.uptime()'), 0);
  assert.equal(page(all, 'await requireAdmin(req);'), 0);
});

test('a login that copies the name from a cookie, and the query that trusts it', () => {
  const app = (from: string) => flows({ 'server/app.js': `${HEAD}\napp.use((req,res,next)=>{ const name = ${from}; req.user = name; next(); });\napp.get('/me',(req,res)=>{ db.query(\`SELECT * FROM users WHERE name = '\${req.user}'\`); });` }, /SQL/).length;
  assert.equal(app('req.cookies.session_user'), 1);
  assert.equal(app('lookup(req.cookies.sid)'), 0);
});

test('a schema hands on the text it accepts, field by field', () => {
  const schema = "const Body = z\n  .object({ page: z.string().url().optional(), n: z.number(), kind: z.enum(['a', 'b']), id: z.string().uuid(), name: z.string().min(1), who: z.object({ bio: z.string() }) }).refine((b) => b.name);";
  const sql = (get: string, use: string, declared = schema) => flows({ 'server/app.js': `${HEAD}\n${declared}\napp.post('/x', async (req, res) => { ${get} db.query(\`SELECT * FROM t WHERE a = '\${${use}}'\`); });` }, /SQL/).length;
  assert.equal(sql('const b = Body.safeParse(req.body); if (!b.success) return res.sendStatus(400);', 'b.data.name'), 1);
  assert.equal(sql('const b = Body.parse(req.body);', 'b.who.bio'), 1);
  assert.equal(sql('const { name } = Body.parse(req.body);', 'name'), 1);
  assert.equal(sql('const { error, value } = Body.validate(req.body); if (error) return;', 'value.name', 'const Body = Joi.object({ name: Joi.string().required() });'), 1);
  assert.equal(sql('const b = Wide.parse(req.body);', 'b.name', `${schema}\nconst Wide = Body.extend({ extra: z.number() });`), 1);
  for (const field of ['n', 'kind', 'id']) assert.equal(sql('const b = Body.parse(req.body);', `b.${field}`), 0, field);
  assert.equal(sql('const { id } = Body.parse(req.body);', 'id'), 0);
  const fetches = (use: string) => post(`const Body = z.object({ page: z.string().url(), n: z.number() }); const b = Body.parse(req.body); fetch(${use});`, /SSRF/).length + flows({ 'server/app.js': `${HEAD}\n${schema}\napp.post('/x', async (req, res) => { const b = Body.safeParse(req.body); const r = await fetch(${use.replace('b.', 'b.data.')}); });` }, /SSRF/).length;
  assert.ok(fetches('b.page') > 0);
  assert.equal(fetches('"https://api.example.com/" + b.n'), 0);
});

test('a schema with one loose field leaves the others text, and names kept from a list are the program\'s own', () => {
  const find = (schema: string, read: string, id: string) => flows({ 'server/app.js': `${HEAD}\nconst Body = z.object({ ${schema} });\napp.post('/x', async (req, res) => { ${read} res.json(await User.findOne({ _id: ${id} })); });` }, /NoSQL|NOSQL/i).length;
  assert.equal(find('id: z.any(), more: z.string()', 'const { id } = Body.parse(req.body);', 'id'), 1);
  assert.equal(find('id: z.any(), more: z.string()', 'const b = Body.parse(req.body);', 'b.id'), 1);
  assert.equal(find('id: z.string(), more: z.record(z.any())', 'const { id } = Body.parse(req.body);', 'id'), 0);
  assert.equal(find('id: z.string(), more: z.record(z.any())', 'const b = Body.parse(req.body);', 'b.id'), 0);
  assert.equal(find('data: z.object({ ip: z.string() }), more: z.any()', 'const { data = {} } = Body.parse(req.body);', 'data.ip'), 0);
  const update = (keep: string) => flows({ 'server/app.js': `${HEAD}\napp.put('/x/:id', (req, res) => { const allowed = ['name', 'color']; const sets = Object.keys(req.body)${keep}.map((k) => \`\${k} = ?\`); db.query(\`UPDATE t SET \${sets.join(', ')} WHERE id = ?\`, [req.params.id]); });` }, /SQL/).length;
  assert.equal(update(''), 1);
  assert.equal(update('.filter((k) => k.length < 90)'), 1);
  assert.equal(update('.filter((k) => !allowed.includes(k))'), 1);
  assert.equal(update('.filter((k) => allowed.includes(k))'), 0);
  assert.equal(update('.filter((k) => allowed.includes(k) && req.body[k] !== undefined)'), 0);
});

test('SQL built from what a language model passes to a tool', () => {
  const tool = (schema: string, body: string) => flows({ 'src/tools.ts': `import { tool } from 'ai';\nimport { z } from 'zod';\nexport async function search(args) { return db.query(${body}); }\nexport const t = tool({ description: 'search', inputSchema: z.object({ ${schema} }), execute: async (args) => search(args) });` }, /SQL/).length;
  assert.equal(tool('filter: z.string()', '`SELECT * FROM people WHERE ${args.filter}`'), 1);
  assert.equal(tool('max: z.number()', '`SELECT * FROM people LIMIT ${args.max}`'), 0);
  assert.equal(tool('filter: z.string()', "'SELECT * FROM people WHERE name = ?', [args.filter]"), 0);
  const mcp = (type: string) => flows({ 'src/server.ts': `import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\nimport { exec } from 'child_process';\nserver.tool('ping', { host: ${type} }, async ({ host }) => { exec(\`ping -c 1 \${host}\`); });` }, /CMD/).length;
  assert.equal(mcp('z.string()'), 1);
  assert.equal(mcp("z.enum(['a.example', 'b.example'])"), 0);
});
