import assert from 'node:assert/strict';
import test from 'node:test';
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
