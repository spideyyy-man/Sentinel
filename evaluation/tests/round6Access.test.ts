import test from 'node:test';
import assert from 'node:assert/strict';
import { runLayer3SourceToSink } from '../../server/engine/layer3SourceToSink';
import { rowSecurity } from '../../server/engine/sqlRowSecurity';

const file = (path: string, content: string) => ({ path, content, size: Buffer.byteLength(content) });
type Files = Record<string, string>;
const scan = (files: Files, rules = /AUTHZ|IDOR/) => runLayer3SourceToSink(Object.entries(files).map(([p, c]) => file(p, c)), 'fullstack').detections
  .filter((d) => rules.test(d.ruleId)).map((d) => `${d.ruleId} ${d.file.split('/').pop()}:${d.line}`);

// A clinic: patients with accounts, a price list nobody owns, a sign-in.
const SCHEMA = 'model User {\n  id String @id\n  email String\n  password String\n}\nmodel Invoice {\n  id String @id\n  userId String\n  total Int\n}\nmodel Treatment {\n  id String @id\n  label String\n}\nmodel Wallet {\n  id String @id\n  userId String\n  balance Int\n}\n';
const SIGN_IN = "import bcrypt from 'bcrypt';\nimport { prisma } from './db';\nexport async function signIn(email, password) { const u = await prisma.user.findUnique({ where: { email } }); return bcrypt.compare(password, u.password); }\n";
const SESSION = "import { cookies } from 'next/headers';\nimport { prisma } from './db';\nexport async function whoIsIt() { const c = (await cookies()).get('sid'); return c ? prisma.user.findUnique({ where: { id: c.value } }) : null; }\n";
const clinic = (extra: Files) => scan({ 'prisma/schema.prisma': SCHEMA, 'src/lib/signIn.ts': SIGN_IN, 'src/lib/whoIsIt.ts': SESSION, 'src/lib/db.ts': 'export const prisma = new PrismaClient();', ...extra });
const DB = "import { prisma } from '../../../lib/db';\nimport { whoIsIt } from '../../../lib/whoIsIt';\n";

test('a Next.js route that answers with somebody\'s records and asks nobody', () => {
  const route = (body: string) => clinic({ 'src/app/api/invoices/route.ts': `${DB}export async function GET(request: Request) {\n  const patient = new URL(request.url).searchParams.get('patientId');\n  ${body}\n}\n` });
  assert.deepEqual(route('const rows = await prisma.invoice.findMany({ where: { userId: patient } });\n  return Response.json({ rows });'), ['BE-MISSING-AUTHZ route.ts:3']);
  assert.deepEqual(route('const me = await whoIsIt();\n  if (!me || me.id !== patient) return new Response(null, { status: 401 });\n  return Response.json(await prisma.invoice.findMany({ where: { userId: me.id } }));'), []);
  // A price list belongs to nobody; a yes or no says little.
  assert.deepEqual(route('const rows = await prisma.treatment.findMany();\n  return Response.json({ rows });'), []);
  assert.deepEqual(route('const found = await prisma.user.findUnique({ where: { id: patient } });\n  return Response.json({ taken: !!found });'), []);
  assert.deepEqual(route('const who = await prisma.user.findUnique({ where: { id: patient }, select: { id: true, nick: true } });\n  return Response.json({ who });'), []);
});

test('the same route in a tool for one person stays silent', () => {
  const route = "import { prisma } from '../../../lib/db';\nexport async function GET(request: Request) {\n  const id = new URL(request.url).searchParams.get('id');\n  const rows = await prisma.invoice.findMany({ where: { userId: id } });\n  return Response.json({ rows });\n}\n";
  assert.deepEqual(scan({ 'prisma/schema.prisma': 'model Invoice {\n  id String @id\n  total Int\n}\n', 'src/app/api/invoices/route.ts': route, 'src/lib/db.ts': 'export const prisma = new PrismaClient();' }), []);
});

test('middleware.ts guards the addresses it matches', () => {
  const route = "import { prisma } from '../../../lib/db';\nexport async function GET() {\n  const rows = await prisma.invoice.findMany();\n  return Response.json({ rows });\n}\n";
  const guard = (matcher: string) => clinic({ 'src/app/api/invoices/route.ts': route, 'src/middleware.ts': `import { NextResponse } from 'next/server';\nexport function middleware(request) {\n  if (!request.cookies.get('sid')) return NextResponse.redirect(new URL('/enter', request.url));\n  return NextResponse.next();\n}\nexport const config = { matcher: ['${matcher}'] };\n` });
  assert.deepEqual(guard('/((?!_next/static).*)'), []);
  assert.deepEqual(guard('/((?!api|_next/static).*)'), ['BE-MISSING-AUTHZ route.ts:2']);
  // The gate hands over to a file next to it.
  const handedOver = (asks: string) => clinic({ 'src/app/api/invoices/route.ts': route, 'src/deskGuard.ts': `import { NextResponse } from 'next/server';\nexport function desk(request) {\n  ${asks}\n  return NextResponse.next();\n}\n`,
    'src/proxy.ts': "// Next.js entry, uses next/server\nimport { desk } from './deskGuard';\nexport default async function proxy(request) { return desk(request); }\nexport const config = { matcher: ['/((?!_next/static).*)'] };\n" });
  assert.deepEqual(handedOver("if (!request.cookies.get('sid')) return NextResponse.redirect(new URL('/enter', request.url));"), []);
  assert.deepEqual(handedOver("request.headers.get('accept-language');"), ['BE-MISSING-AUTHZ route.ts:2']);
});

test('a header the gate fills in says who is calling, if the visitor cannot send it', () => {
  const page = "import { prisma } from '../../lib/db';\nexport default async function handler(req, res) {\n  const email = req.headers['x-desk-mail'];\n  if (!email) return res.status(401).end();\n  if (req.method === 'DELETE') { await prisma.invoice.delete({ where: { id: req.query.id } }); res.json({}); }\n}\n";
  const gate = (drop: string) => clinic({ 'pages/api/invoice.ts': page, 'proxy.ts': `import { NextResponse } from 'next/server';\nexport default async (req) => {\n  const who = await readToken(req.cookies.get('sid'));\n  const headers = new Headers(req.headers);\n  if (who) headers.set('x-desk-mail', who.mail);\n  ${drop}\n  return NextResponse.next({ request: { headers } });\n};\n` });
  assert.deepEqual(gate("else headers.delete('x-desk-mail');").filter((f) => f.includes('AUTHZ')), []);
  assert.deepEqual(gate('').filter((f) => f.includes('AUTHZ')), ['BE-MISSING-AUTHZ invoice.ts:2']);
});

test('one pages/api file without the check that the others make', () => {
  const guarded = "import { prisma } from '../../../lib/db';\nimport { getSession } from 'next-auth/client';\nexport default async function handler(req, res) {\n  const session = await getSession({ req });\n  if (!session) { res.status(401).end(); return; }\n  if (req.method === 'PUT') { await prisma.invoice.update({ where: { id: req.query.id, userId: session.uid }, data: { total: 1 } }); res.json({}); }\n}\n";
  const open = "import { prisma } from '../../../lib/db';\nexport default async function handler(req, res) {\n  if (req.method === 'DELETE') {\n    await prisma.invoice.delete({ where: { id: req.query.id } });\n    res.json({});\n  }\n}\n";
  assert.deepEqual(clinic({ 'pages/api/invoice/[id]/edit.ts': guarded, 'pages/api/invoice/[id].ts': open }), ['BE-MISSING-AUTHZ [id].ts:2']);
  assert.deepEqual(clinic({ 'pages/api/invoice/[id]/edit.ts': guarded }), []);
});

test('server actions are addresses too', () => {
  const action = (body: string) => clinic({ 'src/actions/wallet.ts': `'use server';\nimport { prisma } from '../lib/db';\nimport { whoIsIt } from '../lib/whoIsIt';\nexport const moveFunds = async ({ sourceId, targetId, amount }) => {\n  ${body}\n  await prisma.wallet.update({ where: { id: sourceId }, data: { balance: { decrement: amount } } });\n  await prisma.wallet.update({ where: { id: targetId }, data: { balance: { increment: amount } } });\n};\n` });
  assert.deepEqual(action(''), ['BE-MISSING-AUTHZ wallet.ts:4']);
  assert.deepEqual(action("const me = await whoIsIt();\n  const from = await prisma.wallet.findUnique({ where: { id: sourceId } });\n  if (from.userId !== me.id) throw new Error('forbidden');"), []);
});

test('GraphQL root members, and a caller who is identified and then ignored', () => {
  const api = (members: string) => scan({
    'api/server.js': "const express = require('express');\nconst { graphqlHTTP } = require('express-graphql');\nconst { schema, api } = require('./schema');\nconst app = express();\napp.use('/q', graphqlHTTP({ schema, rootValue: api }));\napp.listen(1);\n",
    'api/tokens.js': "const jwt = require('jsonwebtoken');\nexports.userFromToken = (t) => jwt.verify(t, process.env.KEY);\n",
    'api/schema.sql': 'CREATE TABLE members (id INT, email TEXT, password TEXT);\nCREATE TABLE payments (id INT, member_id INT, amount INT);\nCREATE TABLE halls (id INT, name TEXT);',
    'api/schema.js': `const { userFromToken } = require('./tokens');\nconst { one, run } = require('./db');\nconst api = {\n  ${members}\n};\nmodule.exports = { api };\n`,
    'api/login.js': "exports.login = (db, name, password) => db.get('SELECT id FROM members WHERE email = ? AND password = ?', [name, password]);\n",
  });
  assert.deepEqual(api("payment: ({ id }) => one('SELECT * FROM payments WHERE id = ?', [id]),"), ['BE-MISSING-AUTHZ schema.js:4']);
  assert.deepEqual(api("hall: ({ id }) => one('SELECT * FROM halls WHERE id = ?', [id]),"), []);
  const change = (check: string) => api(`editMember: ({ token, memberId, email }) => {\n    const who = userFromToken(token);\n    if (!who) throw new Error('unauthorized');\n    ${check}\n    run('UPDATE members SET email = ? WHERE id = ?', [email, memberId]);\n  },`);
  assert.deepEqual(change(''), ['BE-BOLA-IDOR schema.js:4']);
  assert.deepEqual(change("if (who.id !== memberId) throw new Error('forbidden');"), []);
});

test('a NestJS resolver behind a sign-in changes the record the client names', () => {
  const resolver = (decorators: string, body: string) => clinic({
    'src/guards.ts': "@Injectable()\nexport class SignedInGuard { canActivate(ctx) { const r = ctx.getArgs()[2].req; r.user = verify(r.headers.authorization); return !!r.user; } }\n",
    'src/invoice.service.ts': "@Injectable()\nexport class InvoiceService {\n  constructor(private readonly prisma: PrismaService) {}\n  change(id: string, total: number) { return this.prisma.invoice.update({ where: { id }, data: { total } }); }\n}\n",
    'src/invoice.resolver.ts': `import { InvoiceService } from './invoice.service';\n@UseGuards(SignedInGuard, RolesGuard)\n@Resolver()\nexport class InvoiceResolver {\n  constructor(private readonly invoices: InvoiceService) {}\n  @Roles('admin')\n  @Mutation(() => Invoice)\n  voidInvoice(@Args('id') id: string) { return this.invoices.change(id, 0); }\n${decorators}\n  @Mutation(() => Invoice)\n  setTotal(${body}\n}\n`,
  });
  const plain = "@Args('id') id: string, @Args('total') total: number) { return this.invoices.change(id, total); }";
  assert.ok(resolver('', plain).includes('BE-BOLA-IDOR invoice.resolver.ts:11'));
  assert.deepEqual(resolver("  @Roles('admin')", plain), []);
  assert.deepEqual(resolver('', "@CurrentUser() me: User, @Args('id') id: string) { return this.invoices.changeFor(me.id, id); }"), []);
});

const GUARDS = "const jwt = require('jsonwebtoken');\nexports.signedIn = (req, res, next) => { try { req.user = jwt.verify(req.headers.authorization, process.env.KEY); } catch (e) { return res.sendStatus(401); } next(); };\nexports.staffOnly = (req, res, next) => { if (!req.user || req.user.role !== 'admin') return res.sendStatus(403); next(); };\n";
const express = (routes: string) => scan({ 'src/guards.js': GUARDS, 'src/app.js': `const express = require('express');\nconst { signedIn, staffOnly } = require('./guards');\nconst { Account, Enquiry } = require('./models');\nconst app = express();\n${routes}\napp.listen(1);\n` });

test('any signed-in user names the account that gets the new password', () => {
  assert.deepEqual(express("app.post('/change-password', signedIn, async (req, res) => {\n  await Account.updateOne({ email: req.body.email }, { hash: digest(req.body.password) });\n  res.json({});\n});"), ['BE-BOLA-IDOR app.js:5']);
  assert.deepEqual(express("app.post('/change-password', signedIn, async (req, res) => {\n  await Account.updateOne({ _id: req.user.id }, { hash: digest(req.body.password) });\n  res.json({});\n});"), []);
  assert.deepEqual(express("app.post('/reset-password', async (req, res) => {\n  await Account.updateOne({ email: req.body.email, resetToken: req.body.token }, { hash: digest(req.body.password) });\n  res.json({});\n});"), []);
});

test('a public form may be filled in by everyone and read by the staff', () => {
  const form = "app.post('/contact', async (req, res) => { await Enquiry.create({ text: req.body.text }); res.json({}); });\napp.delete('/contact/:id', signedIn, staffOnly, async (req, res) => { await Enquiry.deleteOne({ _id: req.params.id }); res.json({}); });\n";
  assert.deepEqual(express(`${form}app.get('/contact', async (req, res) => res.json(await Enquiry.find()));`), ['BE-MISSING-AUTHZ app.js:7']);
  assert.deepEqual(express(`${form}app.get('/contact', signedIn, staffOnly, async (req, res) => res.json(await Enquiry.find()));`), []);
});

test('an owner check that waves through what has no owner', () => {
  const guard = (rest: string) => scan({ 'src/albumOwner.guard.ts': `export class AlbumOwnerGuard {\n  async canActivate(ctx) {\n    const album = await load(ctx);\n    ${rest}\n    return album.ownerId === ctx.user.id;\n  }\n}\n` });
  assert.deepEqual(guard('if (!album.ownerId) return true;'), ['BE-MISSING-AUTHZ albumOwner.guard.ts:4']);
  assert.deepEqual(guard('if (!album.ownerId) return false;'), []);
});

test('a role the client overwrites', () => {
  const join = (record: string) => scan({ 'src/actions/join.ts': `'use server';\nimport { prisma } from '../db';\nexport async function join(form) {\n  await prisma.user.create({ data: ${record} });\n}\n` }, /MASS/);
  assert.deepEqual(join("{ role: 'member', ...form }"), ['BE-MASS-ASSIGNMENT join.ts:4']);
  assert.deepEqual(join("{ ...form, role: 'member' }"), []);
  assert.deepEqual(join("{ role: 'member', ...DEFAULTS }"), []);
});

test('a payment event that is credited as often as it arrives', () => {
  const hook = (before: string) => scan({ 'src/app/api/pay/route.ts': `import { prisma } from '../../../db';\nexport async function POST(request) {\n  const event = stripe.webhooks.constructEvent(await request.text(), request.headers.get('stripe-signature'), process.env.S);\n  ${before}\n  if (event.type === 'checkout.session.completed') {\n    await prisma.user.update({ where: { id: event.data.object.metadata.who }, data: { credits: { increment: 10 } } });\n  }\n  return new Response('ok');\n}\n` }, /WEBHOOK/);
  assert.deepEqual(hook(''), ['BE-WEBHOOK-REPLAY route.ts:5']);
  assert.deepEqual(hook('if (await prisma.seen.findUnique({ where: { id: event.id } })) return new Response();'), []);
});

const sql = (text: string, app = '') => rowSecurity([file('supabase/migrations/1.sql', text), file('src/client.ts', app)]).map((d) => `${d.ruleId}:${d.line}`);
const DIARY = 'create table public.diaries (\n  id bigint primary key,\n  user_id uuid not null,\n  body text\n);\n';
const COVERED = 'create table letters (id int, user_id uuid);\nalter table letters enable row level security;\n';

test('personal tables of a browser-facing database need row level security', () => {
  assert.deepEqual(sql(COVERED + DIARY), ['SQL-RLS-MISSING:3']);
  assert.deepEqual(sql(`${COVERED}${DIARY}alter table public.diaries enable row level security;`), []);
  assert.deepEqual(sql(`${COVERED}${DIARY}revoke all on public.diaries from anon, authenticated;`), []);
  assert.deepEqual(sql(`${COVERED}create table moods (id int, label text);`), []);
  // Only the server talks to this database.
  assert.deepEqual(sql(DIARY), []);
  assert.deepEqual(sql(DIARY, "createClient(url, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY).from('diaries').select()"), ['SQL-RLS-MISSING:1']);
  assert.deepEqual(rowSecurity([file('db/1.sql', DIARY)]), []);
});

test('functions with their owner\'s rights, and buckets', () => {
  const fn = (body: string, who = 'anon') => sql(`${COVERED}create function all_letters() returns setof letters language sql security definer as $$ ${body} $$;\ngrant execute on function all_letters() to ${who};`);
  assert.deepEqual(fn('select * from letters'), ['SQL-DEFINER-ANON:3']);
  assert.deepEqual(fn('select * from letters where user_id = auth.uid()'), []);
  assert.deepEqual(fn('select * from letters', 'service_role'), []);
  const bucket = (name: string, open: boolean) => sql(`insert into storage.buckets (id, name, public) values ('${name}', '${name}', ${open});`);
  assert.deepEqual(bucket('invoices', true), ['SQL-BUCKET-PUBLIC:1']);
  assert.deepEqual(bucket('invoices', false), []);
  assert.deepEqual(bucket('avatars', true), []);
});

test('a counter next to guarded resolvers', () => {
  const shop = (sql: string) => scan({ 'src/shop.resolver.ts': `@Resolver()\nexport class ShopResolver {\n  @UseGuards(SignedInGuard)\n  @Query(() => [Item])\n  items() { return this.db.query('SELECT * FROM items'); }\n  @Mutation(() => Boolean)\n  seen(@Args('id') id: string) { return this.db.query('${sql}', [id]); }\n}\n` });
  assert.deepEqual(shop('UPDATE items SET views = views + 1 WHERE id = $1'), []);
  assert.deepEqual(shop('UPDATE items SET label = 1 WHERE id = $1'), ['BE-MISSING-AUTHZ shop.resolver.ts:7']);
});

test('a tool server on the network asks who is calling', () => {
  const server = (before: string, host = '') => scan({ 'src/http.ts': `import express from 'express';\nimport { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';\nimport { exec } from 'node:child_process';\nconst app = express();\n${before}\napp.post('/rpc', async (req, res) => {\n  const transport = new StreamableHTTPServerTransport({});\n  await build((cmd) => exec(cmd)).connect(transport);\n  await transport.handleRequest(req, res, req.body);\n});\napp.listen(3000${host});\n` });
  assert.deepEqual(server(''), ['BE-MISSING-AUTHZ http.ts:6']);
  assert.deepEqual(server("app.use((req, res, next) => { if (req.headers.authorization !== `Bearer ${process.env.KEY}`) return res.sendStatus(401); next(); });"), []);
  assert.deepEqual(server('', ", '127.0.0.1'"), []);
  assert.deepEqual(server('', ", open ? '0.0.0.0' : '127.0.0.1'"), ['BE-MISSING-AUTHZ http.ts:6']);
});

test('a roles guard counts only where a role is named', () => {
  const desk = (roles: string) => scan({
    'src/roles.guard.ts': "@Injectable()\nexport class RolesGuard { canActivate(ctx) { const roles = this.reflector.get('roles', ctx.getHandler()); if (!roles) return true; return roles.includes(ctx.switchToHttp().getRequest().user.role); } }\n",
    'src/desk.controller.ts': `@Controller('desks')\n@UseGuards(JwtAuthGuard, RolesGuard)\nexport class DeskController {\n  @Roles('admin')\n  @Post('open')\n  open(@Body() b: OpenDto) { return this.repo.save(b); }\n${roles}\n  @Delete(':id')\n  close(@Param('id') id: string) { return this.repo.delete(id); }\n}\n`,
  });
  assert.match(desk('').join(), /^[A-Z-]*IDOR desk\.controller\.ts:9$/);
  assert.deepEqual(desk("  @Roles('admin')"), []);
});

test('a list of people in memory, and a page that only mentions it', () => {
  const app = (answer: string) => scan({ 'src/app.js': `const express = require('express');\nconst jwt = require('jsonwebtoken');\nconst app = express();\nconst customers = [{ id: 1, email: 'a@example.org', password: 'x' }];\napp.post('/login', (req, res) => { const m = customers.find((x) => x.email === req.body.email && x.password === req.body.password); res.json({ token: m && jwt.sign({ id: m.id }, process.env.KEY) }); });\napp.get('/people/:id', (req, res) => {\n  ${answer}\n});\napp.listen(1);\n` });
  assert.deepEqual(app('const one = customers.find((x) => x.id === Number(req.params.id));\n  res.json(one);'), ['BE-MISSING-AUTHZ app.js:6']);
  assert.deepEqual(app("const page = render(req.params.id);\n  res.send(`<p>All customers are listed at /api/customers/1</p>${page}`);"), []);
});

test('a GraphQL address behind a sign-in', () => {
  const api = (member: string) => scan({
    'src/schema.sql': 'CREATE TABLE users (id INT, email TEXT, password TEXT);\nCREATE TABLE payslips (id INT, user_id INT, amount INT);',
    'src/guards.js': GUARDS,
    'src/root.js': `const db = require('./db');\nconst rootValue = {\n  ${member}\n};\nmodule.exports = { rootValue };\n`,
    'src/app.js': "const express = require('express');\nconst { graphqlHTTP } = require('express-graphql');\nconst { signedIn } = require('./guards');\nconst { rootValue } = require('./root');\nconst app = express();\napp.use('/graphql', signedIn, graphqlHTTP({ schema, rootValue }));\napp.listen(1);\n",
  });
  assert.deepEqual(api("payslip: async (args) => { const rows = await db.query('SELECT * FROM payslips WHERE id = ?', [args.id]); return rows[0]; },"), ['BE-BOLA-IDOR root.js:3']);
  assert.deepEqual(api("payslips: async (args, req) => { const rows = await db.query('SELECT * FROM payslips WHERE user_id = ?', [req.user.id]); return rows; },"), []);
});

test('a guard that loads the record and asks for its owner', () => {
  const album = (condition: string) => scan({
    'src/album.guard.ts': `@Injectable()\nexport class AlbumGuard extends JwtGuard {\n  async canActivate(ctx) {\n    const request = ctx.switchToHttp().getRequest();\n    const album = await this.prisma.album.findUnique({ where: { id: request.params.id } });\n    ${condition}\n    return true;\n  }\n}\n`,
    'src/album.service.ts': "@Injectable()\nexport class AlbumService {\n  constructor(private prisma: PrismaService) {}\n  remove(id: string) { return this.prisma.album.delete({ where: { id } }); }\n}\n",
    'src/album.controller.ts': "import { AlbumService } from './album.service';\n@Controller('albums')\nexport class AlbumController {\n  constructor(private albums: AlbumService) {}\n  @Delete(':id')\n  @UseGuards(AlbumGuard)\n  remove(@Param('id') id: string) { return this.albums.remove(id); }\n}\n",
  });
  assert.deepEqual(album('if (album.creatorId !== request.user.id) throw new ForbiddenException();'), []);
  assert.notDeepEqual(album('request.seen = true;'), []);
});

test('one password for a tool with nobody to keep apart', () => {
  const tool = (rest: string) => scan({ 'src/server.js': `const express = require('express');\nconst app = express();\nfunction checkAuth(req, res, next) { if (req.headers.authorization !== process.env.TOOL_PASSWORD) return res.sendStatus(401); next(); }\napp.delete('/feeds/:id', checkAuth, async (req, res) => { await Feed.deleteOne({ _id: req.params.id }); res.json({}); });\n${rest}\napp.listen(1);\n` });
  assert.deepEqual(tool(''), []);
  assert.deepEqual(tool("app.post('/people', checkAuth, async (req, res) => { await User.create({ name: req.body.name }); res.json({}); });"), ['BE-BOLA-IDOR server.js:4']);
});

test('everybody\'s expenses for whoever is signed in', () => {
  const list = (columns: string, end = '') => scan({ 'lib/db.ts': `db.exec("CREATE TABLE users (id INTEGER, email TEXT, password TEXT)");\ndb.exec(\`CREATE TABLE expenses (\n id INTEGER,\n user_id INTEGER NOT NULL,\n ${columns}\n)\`);`, 'lib/auth.ts': `import bcrypt from 'bcryptjs';\nexport function login(user, password) { return bcrypt.compareSync(password, user.password); }\nexport async function requireUser(request) { const user = await readSession(request); if (!user) throw new Response('no', { status: 401 }); return user; }`, 'app/api/expenses/route.ts': `import { requireUser } from '@/lib/auth';\nimport db from '@/lib/db';\nexport async function GET(request: Request) {\n  await requireUser(request);\n  const rows = db.prepare("SELECT * FROM expenses${end}").all();\n  return Response.json(rows);\n}` }).length;
  assert.equal(list('title TEXT,\n amount REAL'), 1);
  assert.equal(list('title TEXT,\n body TEXT'), 0);
});
