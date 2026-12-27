import assert from 'node:assert/strict';
import test from 'node:test';
import { runAppSecurityContextAnalysis } from '../../server/engine/appSecurityContext';
import { runJsSecurityRules } from '../../server/engine/jsSecurityRules';
import { runLayer2AstAnalysis } from '../../server/engine/layer2AstAnalyzer';
import { runLayer3SourceToSink } from '../../server/engine/layer3SourceToSink';

type Files = Record<string, string>;
const files = (all: Files) => Object.entries(all).map(([path, content]) => ({ path, content, size: Buffer.byteLength(content) }));
const lines = (found: { ruleId: string; file: string; line: number }[], rule: RegExp) => found.filter((d) => rule.test(d.ruleId)).map((d) => `${d.file.split('/').pop()}:${d.line}`);
const access = (all: Files, rule = /AUTHZ|IDOR/) => lines(runLayer3SourceToSink(files(all), 'fullstack').detections, rule);
const rules = (all: Files, rule: string) => lines(runJsSecurityRules(files(all), { backend: true, frontend: false }), new RegExp(`^${rule}$`));
const csrf = (all: Files, rule: RegExp) => lines(runAppSecurityContextAnalysis(files(all), 'fullstack').detections, rule);

const TABLES = 'CREATE TABLE users (id INT, email TEXT, password TEXT, role TEXT);\nCREATE TABLE invoices (id INT, user_id INT, total INT);\nCREATE TABLE messages (id INT, sender_id INT, body TEXT);';
const HEAD = "const express=require('express');const app=express();const db=require('./db');const bcrypt=require('bcrypt');const jwt=require('jsonwebtoken');";
const LOGIN = "app.post('/login',async (req,res)=>{ const u=await db.get('SELECT * FROM users WHERE email = ?',[req.body.email]); if(!u||!await bcrypt.compare(req.body.password,u.password)) return res.sendStatus(401); req.session.userId=u.id; res.json({ok:1}); });";
const app = (...routes: string[]): Files => ({ 'schema.sql': TABLES, 'server.js': [HEAD, LOGIN, ...routes, 'app.listen(1);'].join('\n') });
const GUARD = "const signedIn=(req,res,next)=>req.session.userId?next():res.sendStatus(401);";

test('a route that fills the database with known accounts', () => {
  const seed = (check: string) => app(`app.get('/populate',async (req,res)=>{ ${check} await db.collection('users').insertMany([{ email:'a@x.io', password:'letmein1' }]); res.end(); });`);
  assert.deepEqual(access(seed('')), ['server.js:3']);
  assert.deepEqual(access(seed("if(process.env.NODE_ENV==='production') return res.sendStatus(404);")), []);
});

test('conversations open to whoever knows the number', () => {
  const read = (path: string, body: string) => app(`app.get('${path}',async (req,res)=>{ ${body} });`);
  assert.equal(access(read('/conversations/:id', "res.json(await db.all('SELECT * FROM messages WHERE room = ?',[req.params.id]));")).length, 1);
  assert.equal(access(read('/inbox/:userId', "const list=await Message.find({ to: req.params.userId }); res.json(list);")).length, 1);
  assert.deepEqual(access(read('/conversations/:id', "const u=req.session.userId; if(!u) return res.sendStatus(401); res.json(await db.all('SELECT * FROM messages WHERE room = ? AND sender_id = ?',[req.params.id,u]));")), []);
});

test('a guard that asks for a sign-in does not say whose list it is; a count is nobody\'s record', () => {
  const list = (body: string) => app(GUARD, "app.get('/mine',signedIn,async (req,res)=>{ const rows=await db.all('SELECT * FROM invoices WHERE user_id = ?',[req.session.userId]); res.json(rows); });", `app.get('/bills',signedIn,async (req,res)=>{ ${body} });`);
  assert.deepEqual(access(list("const rows=await db.all('SELECT * FROM invoices'); res.json(rows);")), ['server.js:5']);
  assert.deepEqual(access(list("const rows=await db.all('SELECT * FROM invoices'); rows.forEach((r)=>{ sheet.addRow({ total: r.total }); }); await book.xlsx.write(res); res.end();")), ['server.js:5']);
  assert.deepEqual(access(list("const n=await db.count('SELECT COUNT(*) FROM invoices'); const any=n>0; res.json({ any });")), []);
});

test('a password reset request wipes nothing', () => {
  assert.deepEqual(access(app("app.post('/auth/reset',async (req,res)=>{ const u=await db.get('SELECT id FROM users WHERE email = ?',[req.body.email]); if(u) await db.run('UPDATE users SET code = ? WHERE id = ?',[1,u.id]); res.end(); });")), []);
  const wipe = "app.get('/reset-db',async (req,res)=>{ await db.exec('DROP TABLE users'); res.end(); });";
  const plain = (check: string) => ({ 'schema.sql': TABLES, 'server.js': `const app=require('express')();const db=require('./db');\napp.post('/login',async (req,res)=>{ res.json(await db.get('SELECT id FROM users WHERE password = ?',[req.body.password])); });\n${wipe}\n${check}\napp.listen(1);` });
  assert.deepEqual(access(plain('')), ['server.js:3']);
  // Callers are known by a header of the app's own, so what stays open may be meant to be.
  const info = (check: string) => ({ ...plain(check), 'server.js': plain(check)['server.js'].replace(wipe, "app.get('/owner/:id',async (req,res)=>{ const u=await db.get('SELECT * FROM users WHERE id = ?',[req.params.id]); res.json(u); });") });
  assert.equal(access(info('')).length, 1);
  assert.deepEqual(access(info("app.get('/x',(req,res)=>{ if(!known(req.headers['x-app-token'])) return res.end(); res.json({}); });")), []);
  assert.equal(access(app("app.get('/reset-db',async (req,res)=>{ await db.exec('DROP TABLE users'); res.end(); });")).length, 1);
});

test('a function that knows the caller and forgets to ask', () => {
  const tool = (body: string): Files => ({
    'schema.ts': "import { pgTable, integer, text } from 'drizzle-orm/pg-core';\nexport const users = pgTable('users', { id: integer('id'), email: text('email'), password: text('password') });\nexport const invoices = pgTable('invoices', { id: integer('id'), userId: integer('user_id'), total: integer('total') });",
    'tools.ts': `import { db } from './db';\nimport { invoices } from './schema';\nexport async function invoiceTotal(ctx: Caller, args: { invoiceId: number }) {\n${body}\n}`,
  });
  assert.deepEqual(access(tool('  const [row] = await db.select().from(invoices).where(eq(invoices.id, args.invoiceId));\n  return row;')), ['tools.ts:4']);
  assert.deepEqual(access(tool('  await db.update(invoices).set({ total: 0 }).where(eq(invoices.id, args.invoiceId));')), ['tools.ts:4']);
  assert.deepEqual(access(tool('  const [row] = await db.select().from(invoices).where(and(eq(invoices.id, args.invoiceId), eq(invoices.userId, ctx.userId)));\n  return row;')), []);
  assert.deepEqual(access(tool('  const [row] = await db.select().from(invoices).where(eq(invoices.id, args.invoiceId));\n  if (row.userId !== ctx.userId) throw new Error("no");\n  return row;')), []);
  // Asked for only to refuse a second one.
  assert.deepEqual(access(tool('  const taken = await db.query.invoices.findFirst({ where: { id: args.invoiceId } });\n  if (taken) { throw new Error("exists"); }\n  await db.insert(links).values({ user: ctx.userId });')), []);
  const service = (find: string): Files => ({ 'schema.sql': TABLES, 'bill.service.ts': `export class BillService {\n  async copy(dto: Dto, userId?: number) {\n    const ids = dto.lines.map((l) => l.invoiceId);\n    const found = await this.invoiceRepository.find(${find});\n    const bill = this.bills.create({ found });\n    if (userId != null) bill.owner = userId;\n    return bill;\n  }\n}` });
  assert.deepEqual(access(service('{ id: { $in: ids } }')), ['bill.service.ts:4']);
  assert.deepEqual(access(service('{ id: { $in: ids }, owner: userId }')), []);
});

test('an injected service that compares the owner speaks for its controller', () => {
  const nest = (load: string): Files => ({
    'schema.sql': TABLES,
    'invoice.controller.ts': "import { Controller, Get, Param, UseGuards } from '@nestjs/common';\nimport { InvoiceService } from './invoice.service';\n@Controller('invoices')\n@UseGuards(JwtAuthGuard)\nexport class InvoiceController {\n  constructor(private readonly invoices: InvoiceService) {}\n  @Get(':id')\n  async one(@Param('id') id: number, @CurrentUser() user: User) {\n    return this.invoices.findOne(id, user.id);\n  }\n}",
    'invoice.service.ts': `import { Injectable } from '@nestjs/common';\n@Injectable()\nexport class InvoiceService {\n  async findOne(id: number, userId: number) {\n    ${load}\n  }\n}`,
  });
  const both = (all: Files) => [...access(all, /IDOR/), ...lines(runLayer2AstAnalysis(files(all), 'fullstack').detections, /IDOR/)];
  assert.deepEqual(both(nest('return this.invoiceRepository.findOneOrFail({ id, owner: userId });')), []);
  assert.ok(both(nest('return this.invoiceRepository.findOneOrFail({ id });')).length > 0);
});

test('a record whose writer took the owner out is meant for everybody', () => {
  const show = (projection: string) => lines(runLayer2AstAnalysis(files({ 'app.js': `const app=require('express')();\napp.get('/i/:id',(req,res)=>{ Picture.findOne({ _id: req.params.id }${projection}, (e,doc)=>res.json(doc)); });` }), 'fullstack').detections, /IDOR/);
  assert.equal(show('').length, 1);
  assert.deepEqual(show(', { createdBy: false, ip: false }'), []);
});

test('a role asked for in the request stands beside the real check', () => {
  const gate = (test: string) => rules({ 'gate.js': `app.get('/kpi',(req,res)=>{ const user=req.session.user; if (${test}) return res.json(figures); return res.sendStatus(403); });` }, 'BE-CLIENT-ADMIN-FLAG').length;
  assert.equal(gate("user.role === 'admin' || req.query.role === 'admin'"), 1);
  assert.equal(gate("user.role === 'admin' || req.body.bypass === 'true'"), 1);
  assert.equal(gate("user.role === 'admin' || user.id === report.ownerId"), 0);
  const refuse = (test: string) => rules({ 'gate.js': `app.get('/kpi',(req,res)=>{ const user=req.session.user; const { role }=req.body; if (${test}) return res.sendStatus(403); res.json(figures); });` }, 'BE-CLIENT-ADMIN-FLAG').length;
  assert.equal(refuse("user.role !== 'admin' && req.query.override !== 'yes'"), 1);
  assert.equal(refuse("role !== 'admin'"), 1);
  assert.equal(refuse("role === 'admin'"), 0);
  assert.equal(refuse("role === 'admin' && user.role !== 'admin'"), 0);
  const taken = (value: string) => rules({ 'gate.js': `function need(...roles){ return (req,res,next)=>{ const role=${value}; if(roles.includes(role)) return next(); res.sendStatus(403); }; }` }, 'BE-CLIENT-ADMIN-FLAG').length;
  assert.equal(taken("req.query.role || req.session.role"), 1);
  assert.equal(taken("req.session.role || 'guest'"), 0);
});

test('a login remembered as a plain name', () => {
  const express = (set: string, read: string) => rules({ 'server.js': `${HEAD}\napp.post('/login',(req,res)=>{ ${set} res.end(); });\napp.get('/me',async (req,res)=>{ ${read} });` }, 'BE-COOKIE-IDENTITY');
  const lookup = "const u=await db.get('SELECT * FROM users WHERE name = ?', [req.cookies.username]); res.json(u);";
  assert.deepEqual(express("res.cookie('username', user.username);", lookup), ['server.js:2']);
  assert.equal(express("res.cookie('user', JSON.stringify({ id: user.id, role: user.role }));", "req.user = JSON.parse(req.cookies.user); res.json(req.user);").length, 1);
  assert.deepEqual(express("res.cookie('username', user.username, { signed: true });", lookup), []);
  assert.deepEqual(express("res.cookie('remembered_username', user.username);", "res.render('login', { name: req.cookies.remembered_username });"), []);
  assert.deepEqual(express("res.cookie('session', session.token);", "const u=await db.get('SELECT * FROM sessions WHERE token = ?', [req.cookies.session]); res.json(u);"), []);
  const next = (guard: string) => rules({ 'app/login/route.ts': "export async function POST(req){ const user=await login(req);\n(await cookies()).set('userId', String(user.id)); return Response.json({}); }", 'app/me/route.ts': `export async function GET(){ const userId=(await cookies()).get('userId')?.value; ${guard} return Response.json(await db.query('SELECT * FROM users WHERE id = $1', [userId])); }` }, 'BE-COOKIE-IDENTITY');
  assert.deepEqual(next(''), ['route.ts:2']);
  assert.deepEqual(next('verifySession(userId);'), []);
  assert.equal(rules({ 'server.ts': "app.post('/login', async (c) => {\n setCookie(c, 'user_id', user.id); return c.json({}); });\napp.get('/me', async (c) => { const id = getCookie(c, 'user_id'); if (!id) return c.json({}, 401); return c.json(await load(id)); });" }, 'BE-COOKIE-IDENTITY').length, 1);
});

test('sockets nobody signs in on', () => {
  const chat = (before: string, extra: Files = {}) => rules({ 'users.js': "app.post('/login',(req,res)=>{ check(req.body.password); });", 'sockets.js': `${before}\nio.on('connection',(socket)=>{ socket.on('send_message',(data)=>{ io.to(data.room).emit('message', data); }); });`, ...extra }, 'BE-SOCKET-NO-AUTH');
  assert.deepEqual(chat("const io=require('socket.io')(server);"), ['sockets.js:2']);
  assert.deepEqual(chat("io.use((socket,next)=>check(socket.handshake.auth.token,next));"), []);
  assert.deepEqual(rules({ 'sockets.js': "io.on('connection',(socket)=>{ socket.on('message',(m)=>io.emit('message', m)); });" }, 'BE-SOCKET-NO-AUTH'), []);
  const gateway = (guard: string) => rules({ 'auth.ts': 'export class Auth { login(email, password) {} }', 'chat.gateway.ts': `@WebSocketGateway()\n${guard}\nexport class ChatGateway {\n @SubscribeMessage('sendMessage')\n send(@MessageBody() data: Msg) { this.server.emit('message', data); }\n}` }, 'BE-SOCKET-NO-AUTH').length;
  assert.equal(gateway(''), 1);
  assert.equal(gateway('@UseGuards(WsGuard)'), 0);
});

test('a new password without the old one', () => {
  const change = (body: string, path = '/change-password') => rules({ 'server.js': `${HEAD}\napp.post('${path}',async (req,res)=>{ ${body} res.end(); });` }, 'BE-PASSWORD-CHANGE-UNCONFIRMED').length;
  const store = "await db.run('UPDATE users SET password = ? WHERE id = ?',[await bcrypt.hash(req.body.password,10), req.session.userId]);";
  assert.equal(change(store), 1);
  assert.equal(change("const user=await User.findById(req.user.id); user.password=req.body.password; await user.save();"), 1);
  assert.equal(change(`if(!await bcrypt.compare(req.body.oldPassword,u.password)) return res.sendStatus(403); ${store}`), 0);
  assert.equal(change(store, '/reset-password/:token'), 0);
});

test('a token for whoever is named', () => {
  const issue = (path: string, body: string) => rules({ 'server.js': `${HEAD}\napp.post('${path}',async (req,res)=>{ ${body} });` }, 'BE-TOKEN-FOR-ANYONE').length;
  assert.equal(issue('/token', "const { username }=req.body; res.json({ t: jwt.sign({ sub: username }, KEY) });"), 1);
  assert.equal(issue('/api/login', 'req.session.user=req.body.username; res.end();'), 1);
  assert.equal(issue('/token', "const { username, password }=req.body; await check(username, password); res.json({ t: jwt.sign({ sub: username }, KEY) });"), 0);
  assert.equal(issue('/guest', "res.json({ t: jwt.sign({ sub: 'guest' }, KEY) });"), 0);
});

test('tokens and codes that prove nothing or never end', () => {
  const unsigned = (value: string) => rules({ 'jwt.ts': `const ALG = process.env.JWT_ALG ?? '${value}';\nconst header = { alg: ALG, typ: 'JWT' };` }, 'BE-UNSIGNED-TOKEN').length;
  assert.equal(unsigned('none'), 1);
  assert.equal(unsigned('HS256'), 0);
  const reset = (schema: string) => rules({ 'user.js': `const s = { email: String, otp: String, ${schema} };`, 'reset.js': "async function resetPassword(req,res){ const user=await User.findOne({ email: req.body.email }); if(user.otp !== req.body.otp) return res.sendStatus(400); user.password=await hash(req.body.password); await user.save(); }" }, 'BE-RESET-TOKEN-NEVER-EXPIRES').length;
  assert.equal(reset(''), 1);
  assert.equal(reset('otpExpires: Date'), 0);
});

test('every field of the request copied into the record', () => {
  const copy = (loop: string) => rules({ 'server.js': `${HEAD}\napp.put('/me',async (req,res)=>{ const user=await User.findById(req.user.id); ${loop} await user.save(); res.end(); });` }, 'BE-MASS-ASSIGNMENT').length;
  assert.equal(copy('for (const [k, v] of Object.entries(req.body)) { user[k] = v; }'), 1);
  assert.equal(copy('const body = (req.body ?? {}) as Changes; for (const [k, v] of Object.entries(body)) { user[k] = v; }'.replace(' as Changes', '')), 1);
  assert.equal(copy('for (const k in req.body) user[k] = req.body[k];'), 1);
  assert.equal(copy("for (const [k, v] of Object.entries(req.body)) { if (['name','bio'].includes(k)) user[k] = v; }"), 0);
});

test('a login that says which half was wrong, in a sentence with the name in it', () => {
  const login = (a: string, b: string) => rules({ 'server.js': `${HEAD}\napp.post('/login',async (req,res)=>{ const { username }=req.body; const u=await find(username); if(!u) return res.send(\`${a}\`); if(u.pass!==hash(req.body.password)) return res.send(\`${b}\`); req.session.userId=u.id; res.end(); });` }, 'BE-USER-ENUMERATION').length;
  assert.equal(login('User "${username}" does not exist.', 'The password for user "${username}" is incorrect.'), 1);
  assert.equal(login('Invalid credentials.', 'Invalid credentials.'), 0);
});

test('forged requests: a guard before every router, a guide that quotes a session, a link that changes something', () => {
  const site = (cookie: string, extra: Files = {}): Files => ({
    'server.js': `const express=require('express');const session=require('express-session');const admin=require('./routes/admin');const app=express();\napp.use(session({ secret: process.env.S, cookie: { ${cookie} } }));\napp.use((req,res,next)=>{ if(!req.session.user) return res.redirect('/login'); next(); });\napp.use('/admin', admin);`,
    'routes/admin.js': "const router=require('express').Router();\nrouter.post('/addUser',(req,res)=>{ db.run('INSERT INTO users VALUES (?)',[req.body.name]); res.end(); });\nmodule.exports=router;", ...extra });
  assert.deepEqual(csrf(site('httpOnly: true'), /CSRF-MISSING/), ['admin.js:2']);
  assert.deepEqual(csrf(site('httpOnly: true', { 'guide.js': "console.log(`fix: app.use(session({ cookie: { sameSite: 'strict' } }))`);" }), /CSRF-MISSING/), ['admin.js:2']);
  assert.deepEqual(csrf(site("sameSite: 'strict'"), /CSRF-MISSING/), []);
  const link = (verb: string, body: string) => csrf({ 'server.js': `const app=require('express')();app.use(require('express-session')({ secret: process.env.S }));\napp.${verb}('/api/profile',(req,res)=>{ const id=req.session.userId; ${body} });` }, /CHANGING-GET/).length;
  const store = "db.query('UPDATE users SET bio = ? WHERE id = ?',[req.query.bio,id]); res.end();";
  assert.equal(link('all', store), 1);
  assert.equal(link('all', `if(req.method!=='POST') return res.sendStatus(405); ${store}`), 0);
  // An export builds a document and stores nothing.
  assert.equal(link('get', "const doc=new PDFDocument(); doc.addPage(); const sheet=book.addWorksheet('x'); sheet.addRow([id]); doc.pipe(res);"), 0);
});

test('a caller settled by its tenant, by a helper or by an earlier lookup; a job has none', () => {
  const tool = (params: string, body: string, file = 'service.ts') => access({ 'schema.sql': TABLES, [file]: `import { db } from './db';\nimport { invoices } from './schema';\nexport async function change(${params}) {\n${body}\n}` });
  const change = 'await db.update(invoices).set({ total: 1 }).where(eq(invoices.id, id));';
  assert.equal(tool('actorId: string, id: number', change).length, 1);
  assert.deepEqual(tool('organizationId: string, actorId: string, id: number', 'await db.update(invoices).set({ total: 1 }).where(and(eq(invoices.id, id), eq(invoices.organizationId, organizationId)));'), []);
  assert.deepEqual(tool('actor: Actor, id: number', `const v = await assertReferenceVisible(db, toActor(actor), refFor(id));\nif (!v.ok) return v;\n${change}`), []);
  assert.deepEqual(tool('userId: string, id: number', `return withRLS(userId, async () => {\n${change}\n});`), []);
  assert.deepEqual(tool('userId: string, input: Input', "const owned = await db.query('SELECT invoice_id FROM shares WHERE user_id = ? AND id = ?', [userId, input.id]);\nawait db.update(invoices).set({ total: 1 }).where(eq(invoices.id, owned.invoiceId));"), []);
  assert.deepEqual(tool('actorId: string, id: number', change, 'src/jobs/total.job.ts'), []);
});

test('an administrator asked for inside the handler, and a router required by name behind a guard', () => {
  const admin = (check: string) => app("app.use((req,res,next)=>{ req.isStaff=req.user&&req.user.role==='admin'; next(); });", `app.get('/admin/bills',async (req,res)=>{ const session=req.session; ${check} const rows=await db.all('SELECT * FROM invoices'); res.json(rows); });`);
  assert.deepEqual(access(admin("if(!session.user||!session.user.isAdmin) return res.status(403).end();")), []);
  const panel = (guard: string) => ({ 'schema.sql': TABLES,
    'server.js': `${HEAD}\n${LOGIN}\napp.use('/panel', require('./panel'));\napp.listen(1);`,
    'panel/index.js': `const router=require('express').Router();\nconst signedIn=(req,res,next)=>req.session.userId?next():res.sendStatus(401);\nconst billRoutes=require('./bills');\nrouter.get('/me', signedIn, (req,res)=>res.json({id:req.session.userId}));\nrouter.use('/', ${guard}billRoutes);\nmodule.exports=router;`,
    'panel/bills.js': "const router=require('express').Router();\nconst db=require('../db');\nrouter.delete('/bills/mine', (req,res,next)=>req.session.userId?next():res.sendStatus(401), async (req,res)=>{ await db.run('DELETE FROM invoices WHERE user_id = ?',[req.session.userId]); res.end(); });\nrouter.post('/bills', async (req,res)=>{ await db.run('INSERT INTO invoices (total) VALUES (?)',[req.body.total]); res.end(); });\nmodule.exports=router;" });
  assert.deepEqual(access(panel('signedIn, ')), []);
  assert.deepEqual(access(panel('')), ['bills.js:4']);
});
