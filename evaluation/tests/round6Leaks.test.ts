import assert from 'node:assert/strict';
import test from 'node:test';
import { runLayer1ConfigAndSecrets } from '../../server/engine/layer1ConfigSecrets';
import { runJsSecurityRules } from '../../server/engine/jsSecurityRules';
import { runLayer2AstAnalysis } from '../../server/engine/layer2AstAnalyzer';
import { runLayer3SourceToSink } from '../../server/engine/layer3SourceToSink';
import type { IngestedFile } from '../../shared/types';

type Project = Record<string, string>;
const files = (p: Project | string): IngestedFile[] => Object.entries(typeof p === 'string' ? { 'src/app.ts': p } : p)
  .map(([path, content]) => ({ path, content, size: Buffer.byteLength(content) }) as IngestedFile);
const rules = (p: Project | string, id: string) => runJsSecurityRules(files(p), { backend: true, frontend: true }).filter((d) => d.ruleId === id).length;
const traced = (p: Project | string, id: string) => runLayer3SourceToSink(files(p), 'fullstack').detections.filter((d) => d.ruleId === id).length;

/** Dangerous code is found, its safe twins stay silent. */
function pair(name: string, count: (p: Project | string) => number | Promise<number>, found: (Project | string)[], safe: (Project | string)[]) {
  test(name, async () => {
    for (const p of found) assert.ok(await count(p) > 0, `missed: ${JSON.stringify(p)}`);
    for (const p of safe) assert.equal(await count(p), 0, `false alarm: ${JSON.stringify(p)}`);
  });
}
const by = (id: string) => (p: Project | string) => rules(p, id);
const flow = (id: string) => (p: Project | string) => traced(p, id);

const checker = 'export async function checkPin(user, pin) { return (await load(user)).pin === pin; }\n';
pair('an async check has to be awaited', by('BE-UNAWAITED-CHECK'), [
  `import argon from 'argon2';\nexport async function off(u, d) { if (!argon.verify(u.password, d.password)) throw new Error('no'); }`,
  `${checker}export async function open(u, p) { if (!checkPin(u, p)) throw new Error('no'); }`,
], [
  `import argon from 'argon2';\nexport async function off(u, d) { if (!(await argon.verify(u.password, d.password))) throw new Error('no'); }`,
  `${checker}export async function open(u, p) { const ok = await checkPin(u, p); if (!ok) throw new Error('no'); }`,
  `function checkPin(user, pin) { return user.pin === pin; }\nexport function open(u, p) { if (!checkPin(u, p)) throw new Error('no'); }`,
]);

const make = (body: string) => `function makeToken(user) { ${body} }\n`;
const plain = make(`return Buffer.from(JSON.stringify({ id: user.id, role: user.role })).toString('base64');`);
pair('a token has to be signed', by('BE-UNSIGNED-TOKEN'), [
  `${plain}function readToken(token) { return JSON.parse(Buffer.from(token, 'base64').toString()); }`,
], [
  `${make(`const b = Buffer.from(JSON.stringify({ id: user.id })).toString('base64'); return b + '.' + crypto.createHmac('sha256', key).update(b).digest('hex');`)}function readToken(token) { const [b, s] = token.split('.'); if (!timingSafeEqual(s, mac(b))) return null; return JSON.parse(Buffer.from(b, 'base64').toString()); }`,
  `function packToken(at, epoch) { return Buffer.from(JSON.stringify({ t: at, e: epoch })).toString('base64'); }\nfunction unpackToken(token) { return JSON.parse(Buffer.from(token, 'base64').toString()); }`,
  `function encodeCursor(row) { return Buffer.from(JSON.stringify({ id: row.id })).toString('base64'); }\nfunction decodeCursor(cursor) { return JSON.parse(Buffer.from(cursor, 'base64').toString()); }`,
]);

const hook = (check: string) => `app.post('/pay/hook', async (req, res) => { ${check} const event = req.body; if (event.type === 'payment_intent.succeeded') await markPaid(event.data.object.metadata.order); res.end(); });`;
pair('a payment event has to be signed', by('BE-WEBHOOK-UNSIGNED'), [hook('')], [
  hook(`const event = stripe.webhooks.constructEvent(req.rawBody, req.headers['stripe-signature'], secret);`),
  hook(`verifyWebhook(req);`),
  `function label(type) { return type === 'payment_intent.succeeded' ? 'Paid' : 'Open'; }`,
]);

const reset = (where: string, after = '') => `async function resetPassword(token, next) {
  const row = await db.resetToken.findFirst({ where: { ${where} } });
  if (!row) throw new Error('Token invalid or expired');
  await db.user.update({ where: { id: row.userId }, data: { password: await hash(next) } });
  ${after}
}
async function openSession(user) { return db.session.create({ data: { userId: user.id } }); }`;
pair('a reset token has to expire', by('BE-RESET-TOKEN-NEVER-EXPIRES'), [reset('token')], [
  reset('token, expiresAt: { gt: new Date() }'),
  reset('token').replace('if (!row)', 'if (!row || row.expires < Date.now())'),
]);
pair('a reset ends the open sessions', by('BE-RESET-KEEPS-SESSIONS'), [reset('token')], [
  reset('token', 'await db.session.deleteMany({ where: { userId: row.userId } });'),
  reset('token').split('async function openSession')[0],
]);
pair('keys and reset tokens are stored as digests', by('BE-TOKEN-CLEARTEXT'), [
  reset('token'),
  `async function addKey(db, userId) { const key = randomBytes(32).toString('hex'); await db.query('INSERT INTO api_keys (user_id, key) VALUES (?, ?)', [userId, key]); return key; }`,
], [
  reset('token: sha256(token)'),
  `async function addKey(db, userId) { const key = randomBytes(32).toString('hex'); await db.query('INSERT INTO api_keys (user_id, key_hash) VALUES (?, ?)', [userId, digest(key)]); return key; }`,
]);

pair('tokens need an end', by('BE-JWT-NO-EXPIRY'), [
  `import { SignJWT } from 'jose';\nexport const issue = (id) => new SignJWT({ id }).setProtectedHeader({ alg: 'HS256' }).sign(key);`,
  `const jwt = require('jsonwebtoken');\nfunction issue(user) { return jwt.sign({ id: user.id }, process.env.KEY, { algorithm: 'HS256' }); }`,
], [
  `import { SignJWT } from 'jose';\nexport const issue = (id) => new SignJWT({ id }).setProtectedHeader({ alg: 'HS256' }).setExpirationTime('1h').sign(key);`,
  `const jwt = require('jsonwebtoken');\nfunction issue(user) { return jwt.sign({ id: user.id }, process.env.KEY, { algorithm: 'HS256', expiresIn: '1h' }); }`,
  `const jwt = require('jsonwebtoken');\nfunction issue(user, options) { return jwt.sign({ id: user.id }, process.env.KEY, options); }`,
]);
pair('a short signing key in the code', by('BE-JWT-HARDCODED-SECRET'),
  [`const jwt = require('jsonwebtoken');\nconst KEY = 'hush';\nconst issue = (id) => jwt.sign({ id }, KEY, { expiresIn: '1h' });`],
  [`const jwt = require('jsonwebtoken');\nconst KEY = process.env.KEY;\nconst issue = (id) => jwt.sign({ id }, KEY, { expiresIn: '1h' });`]);

pair('the password itself is not a session', by('BE-CREDENTIAL-IN-COOKIE'), [
  `app.post('/login', (req, res) => { const { pin } = req.body; if (pin === config.pin) res.cookie('ACCESS', pin, { httpOnly: true, secure: true }); res.end(); });`,
  `app.post('/login', (req, res) => { res.cookie('p', req.body.password, { httpOnly: true, secure: true }); res.end(); });`,
], [
  `app.post('/login', (req, res) => { res.cookie('sid', randomUUID(), { httpOnly: true, secure: true }); res.end(); });`,
  `app.post('/map', (req, res) => { res.cookie('mapPinned', 'yes', { httpOnly: true, secure: true }); res.end(); });`,
]);
const jar = (options: string) => `'use server';\nimport { cookies } from 'next/headers';\nexport async function signIn(user) { const store = await cookies(); store.set('app-session', user.sid, ${options}); }`;
pair('session cookies need their flags in every interface', by('BE-INSECURE-COOKIE'), [
  jar(`{ httpOnly: true, path: '/' }`),
  `app.post('/s', (req, res) => { res.cookie('share_token', make(), { httpOnly: true }); res.end(); });`,
  `app.post('/s', (req, res) => { res.cookie('profile', JSON.stringify(user)); res.end(); });`,
], [
  jar(`{ httpOnly: true, secure: true, path: '/' }`),
  jar(`{ httpOnly: true, secure: process.env.NODE_ENV === 'production' }`),
  `app.post('/s', (req, res) => { res.cookie('theme', req.body.theme, { path: '/' }); res.end(); });`,
  `app.post('/s', (req, res) => { res.cookie('csrf_token', make(), { path: '/' }); res.end(); });`,
]);

pair('secrets in the log', by('BE-SENSITIVE-LOG'), [
  `export function start() { console.log('env', process.env); }`,
  `app.use((req, res, next) => { console.log('cookies', req.cookies); next(); });`,
  `app.listen(80, () => { console.log('Default admin password: Wint3r-Sun'); });`,
  `app.listen(80, () => { console.log('Users: root/Wint3rSun, guest/guest2024'); });`,
  { 'src/log.ts': `export function trace(msg, ...rest) { console.debug(msg, ...rest); }`, 'src/a.ts': `import { trace } from './log';\napp.use((req, res, next) => { trace('in', req.headers); next(); });` },
  { 'src/config.ts': `module.exports = { port: 1, adminPassword: process.env.ADMIN_PASSWORD };`, 'src/a.ts': `const config = require('./config');\nexport function go() { console.debug('starting', config); }` },
], [
  `export function start() { console.log('env', process.env.NODE_ENV); }`,
  `app.listen(80, () => { console.log('Reset your password: https://example.org/account2'); });`,
  `app.listen(80, () => { console.log('Reading user data from data/users2024 now'); });`,
  { 'src/log.ts': `export function trace(msg, ...rest) { console.debug(msg, ...rest.map(redact)); }`, 'src/a.ts': `import { trace } from './log';\napp.use((req, res, next) => { trace('in', req.headers); next(); });` },
  `function forget(key) { console.info('forgetting ' + key); return drop(key); }\nexport function out(room) { forget(room.secret); }`,
  { 'src/config.ts': `module.exports = { port: process.env.PORT };`, 'src/a.ts': `const config = require('./config');\nexport function go() { console.debug('starting', config); }` },
]);

const reply = (text: string, before = '') => `server.tool('info', async (args) => { ${before} return { content: [{ type: 'text', text: ${text} }] }; });`;
pair('a tool answer with the environment', by('BE-ENV-EXPOSURE'), [
  reply('JSON.stringify(process.env)'),
  reply('JSON.stringify(info, null, 2)', 'const info = { host: 1, key: process.env.SERVICE_API_KEY };'),
  reply('`value: ${process.env[args.name]}`'),
], [reply('process.version'), reply('`mode ${process.env.NODE_ENV}`'), reply(`process.env.SERVICE_API_KEY ? 'set' : 'missing'`)]);
pair('a tool answer with passwords', by('BE-USER-RECORD-EXPOSURE'),
  [reply(`rows.map((u) => u.name + ' ' + u.password).join('\\n')`, 'const rows = await find(args.name);')],
  [reply(`rows.map((u) => u.name).join('\\n')`, 'const rows = await find(args.name); const password = 1;')]);

const helper = 'export const fail = (ctx, message, status = 400) => { ctx.status = status; ctx.body = { ok: false, message }; };\n';
pair('raw errors through helpers and names', by('BE-ERROR-EXPOSURE'), [
  `${helper}router.post('/a', async (ctx) => { try { await run(); } catch (err) { fail(ctx, err.message); } });`,
  `app.use((err, req, res, next) => { const message = err.message || 'failed'; res.status(500).json({ message }); });`,
  `@Injectable() class S { zip(id) { return new Promise((_, no) => { s.on('error', (err) => { no(new InternalServerErrorException(err)); }); }); } }`,
], [
  `${helper}router.post('/a', async (ctx) => { try { await run(); } catch (err) { log(err.message); fail(ctx, 'failed'); } });`,
  `app.use((err, req, res, next) => { const status = err.status || 500; const message = status < 500 ? err.message : 'failed'; res.status(status).json({ message }); });`,
  `app.use((err, req, res, next) => { let message = err.message; if (!err.expected) message = 'failed'; res.status(500).json({ message }); });`,
  `@Injectable() class S { zip(id) { return new Promise((_, no) => { s.on('error', () => { no(new InternalServerErrorException('failed')); }); }); } }`,
]);

const controller = `import { Controller, Post } from '@nestjs/common';\n@Controller('m')\nexport class MemberController { constructor(private members: MemberService) {}\n @Post('join') async join(@Body() dto: JoinDto) { const result = await this.members.enlist(dto); return result; } }`;
const service = (user: string) => `import { Injectable } from '@nestjs/common';\n@Injectable() export class MemberService { async enlist(dto) { const first = (await this.prisma.user.count()) === 0; const user = await this.prisma.user.create({ data: { name: dto.name, password: await hash(dto.password) }${user} }); return { ok: true, user }; } }`;
pair('the account a service hands to its controller', by('BE-USER-RECORD-EXPOSURE'), [
  { 'src/m.controller.ts': controller, 'src/m.service.ts': service(''), 'src/o.service.ts': `@Injectable() export class OtherService { async enlist(dto) { return 1; } }` },
], [
  { 'src/m.controller.ts': controller, 'src/m.service.ts': service(', select: { id: true, name: true }') },
  { 'src/m.controller.ts': controller.replace('return result;', 'return { ok: result.ok };'), 'src/m.service.ts': service('') },
]);
const people = (name: string) => `export const ${name} = [{ id: 1, mail: 'a@example.org', password: 'x' }];`;
pair('accounts of a list that is imported', by('BE-USER-RECORD-EXPOSURE'), [
  { 'src/data.ts': people('PEOPLE'), 'src/act.ts': `'use server';\nimport { PEOPLE } from './data';\nexport async function me(id) { const p = PEOPLE.find((x) => x.id === id); return p; }` },
], [
  { 'src/data.ts': people('PEOPLE'), 'src/act.ts': `'use server';\nimport { PEOPLE } from './data';\nexport async function me(id) { const p = PEOPLE.find((x) => x.id === id); return { id: p.id, mail: p.mail }; }` },
  { 'src/data.ts': `export const PEOPLE = [{ id: 1, mail: 'a@example.org' }];`, 'src/act.ts': `'use server';\nimport { PEOPLE } from './data';\nexport async function me(id) { return PEOPLE.find((x) => x.id === id); }` },
]);

pair('a schema that offers the password', by('BE-GRAPHQL-SECRET-FIELD'), [
  { 'schema.graphql': 'type Member {\n  id: ID!\n  passwordHash: String\n}\ntype Query { me: Member }' },
  { 'src/m.ts': `@ObjectType()\nexport class Member { @Field() id: string; @Field() password: string; }` },
], [
  { 'schema.graphql': 'input NewMember {\n  password: String!\n}\ntype Member {\n  id: ID!\n}\ntype Mutation { add(password: String!): Member }' },
  { 'src/m.ts': `@ObjectType()\nexport class Member { @Field() id: string; password: string; }\n@InputType()\nexport class NewMember { @Field() password: string; }` },
  { 'src/types.ts': `export type Member = { id: string; password: string };` },
]);

const store = (value: string) => `async function add(db, name, password) { await db.query('INSERT INTO members (name, password) VALUES (?, ?)', name, ${value}); }`;
pair('passwords stored as typed', by('BE-CLEARTEXT-PASSWORD'), [
  store('password'),
  `const add = db.prepare('INSERT INTO boxes (mail, password) VALUES (?, ?)');\nexport function save(box) { add.run(box.mail, box.password); }`,
], [store('await bcrypt.hash(password, 10)'), "const md5 = require('md5');\ndb.run('CREATE TABLE members (id INTEGER, password TEXT)').run(`INSERT INTO members (id, password) VALUES (1, '${md5('x')}')`);", `import { hashPassword } from './h';\n${store('password')}\nexport const go = async (db, b) => add(db, b.name, await hashPassword(b.password));`]);

const mail = (value: string) => `const page = '<html><body>Hi {{name}}</body></html>';\nexport function render(data) { let out = page; for (const key of Object.keys(data)) out = out.replace(\`{{\${key}}}\`, ${value}); return out; }`;
pair('a template filled without escaping', by('BE-TEMPLATE-UNESCAPED'), [mail('data[key]')], [
  mail('escapeHtml(data[key])'),
  `export function path(data) { let out = '/a/{{id}}'; for (const key of Object.keys(data)) out = out.replace(\`{{\${key}}}\`, data[key]); return out; }`,
]);
pair('a socket check that never refuses', by('BE-WEBSOCKET-ANY-ORIGIN'),
  [`const wss = new WebSocketServer({ server, verifyClient: () => true });`, `const wss = new WebSocketServer({ server, verifyClient: (info, done) => { log(info.origin); done(true); } });`],
  [`const wss = new WebSocketServer({ server, verifyClient: ({ origin }) => ALLOWED.has(origin) });`, `const wss = new WebSocketServer({ server, verifyClient: (info, done) => { if (!ALLOWED.has(info.origin)) return done(false); done(true); } });`]);
const upload = (name: string, check = '') => `import multipart from '@fastify/multipart';\napp.post('/up', async (request) => { const part = await request.file(); ${check} await pump(part.file, fs.createWriteStream(path.join(dir, ${name}))); });`;
pair('an upload keeps the name it came with', by('BE-UPLOAD-CLIENT-NAME'), [upload('part.filename')],
  [upload('randomUUID()'), upload('part.filename', `if (!ALLOWED.has(part.mimetype)) throw new Error('type');`)]);
const page = (go: string) => `export async function getServerSideProps(context) { return { props: { back: context.query.back ?? null } }; }\nexport default function Page({ back }) { const router = useRouter(); useEffect(() => { ${go} }, []); return null; }`;
pair('a page address from the query', by('FE-QUERY-REDIRECT'), [page('router.replace(back);')],
  [page(`if (back.startsWith('/') && !back.startsWith('//')) router.replace(back);`), page(`router.replace('/home');`)]);
const saved = `app.post('/s', async (req, res) => { await db.site.update({ where: { id: 1 }, data: { webhook: req.body.webhook } }); res.end(); });\n`;
pair('a stored webhook address', by('BE-STORED-WEBHOOK-SSRF'), [`${saved}async function tell(site) { await axios.post(site.webhook, {}); }`], [
  `${saved}async function tell(site) { if (isPrivateIp(await lookup(site.webhook))) return; await axios.post(site.webhook, {}); }`,
  `async function tell() { await axios.post(config.webhook, {}); }`,
]);
pair('an open inspector', by('BE-DEBUG-INTERFACE'),
  [{ Dockerfile: 'FROM node:22\nCMD ["node", "--inspect=0.0.0.0:9229", "a.js"]', 'a.js': 'start();' }],
  [{ Dockerfile: 'FROM node:22\n# node --inspect=0.0.0.0:9229\nCMD ["node", "--inspect=127.0.0.1:9229", "a.js"]', 'a.js': 'start();' }]);

pair('a sign-out that believes an unread token', async (p) => (await runLayer2AstAnalysis(files(p), 'fullstack')).detections.filter((d) => d.ruleId === 'BE-JWT-DECODE-UNVERIFIED').length, [
  `export class A { async out(token: string) { const { sid } = this.jwtService.decode(token); await this.prisma.session.delete({ where: { id: sid } }); } }`,
], [
  `export class A { async out(token: string) { const { sid } = await this.jwtService.verifyAsync(token); await this.prisma.session.delete({ where: { id: sid } }); } }`,
  `export class A { age(token: string) { return this.jwtService.decode(token).exp; } }`,
]);
const secrets = (p: Project | string) => runLayer1ConfigAndSecrets(files(p), 'fullstack').detections.filter((d) => d.ruleId === 'SEC-HARDCODED-CREDENTIAL').length;
pair('passwords in SQL set-up files', secrets, [
  { 'db/a.sql': `CREATE USER 'shop'@'%' IDENTIFIED BY 'Wint3rSun';` },
  { 'db/a.sql': `INSERT INTO users (name, password, created) VALUES\n('ann', 'Wint3rSun', NOW());` },
], [
  { 'db/a.sql': `CREATE USER 'shop'@'%' IDENTIFIED BY '\${DB_PASSWORD}';` },
  { 'db/a.sql': `INSERT INTO users (name, city, created) VALUES\n('ann', 'Paris2024', NOW());` },
]);

pair('a value put into a page by replacement', flow('TAINT-REFLECTED-XSS'),
  [`app.get('/hi', (req, res) => { const html = '<h1>{{n}}</h1>'.replace('{{n}}', req.query.n); res.send(html); });`],
  [`app.get('/hi', (req, res) => { const html = '<h1>{{n}}</h1>'.replace('{{n}}', escapeHtml(req.query.n)); res.send(html); });`]);
pair('a page put into its frame by a function handed in', flow('TAINT-REFLECTED-XSS'),
  [`module.exports = (withLayout) => { const router = require('express').Router(); router.get('/', (req, res) => { let html = load('a.html'); html = html.replace('{{n}}', req.query.n || ''); html = withLayout(html); res.send(html); }); return router; };`],
  [`module.exports = (withLayout) => { const router = require('express').Router(); router.get('/', (req, res) => { let html = load('a.html'); html = html.replace('{{n}}', escapeHtml(req.query.n || '')); html = withLayout(html); res.send(html); }); return router; };`]);
pair('a browser on the server opens the address', flow('TAINT-SSRF'),
  [`import puppeteer from 'puppeteer';\napp.get('/shot', async (req, res) => { const page = await (await puppeteer.launch()).newPage(); await page.goto(req.query.url); res.end(); });`],
  [`import puppeteer from 'puppeteer';\napp.get('/shot', async (req, res) => { const page = await (await puppeteer.launch()).newPage(); await page.goto('https://example.org/' + encodeURIComponent(req.query.id)); res.end(); });`]);
const shell = (command: string) => `import { exec } from 'child_process';\nimport { promisify } from 'util';\n@Controller('t')\nexport class Tools { private run = promisify(exec);\n @Post() async go(@Body() body: any) { return this.run(${command}); } }`;
pair('a promisified command kept in a field', flow('TAINT-CMD-INJECTION'), [shell('`ping ${body.host}`')], [shell(`'ping example.org'`)]);
const signIn = (text: string) => `import { Injectable, Logger } from '@nestjs/common';\n@Injectable() export class S { async signIn(dto: SignInDto) { this.logger.log(${text}); } }`;
pair('a DTO field in the log', flow('TAINT-LOG-INJECTION'),
  [{ 'src/s.ts': signIn('`Login ${dto.name}`'), 'src/c.ts': `import { S } from './s';\nimport { Body, Controller, Post } from '@nestjs/common';\n@Controller('a') export class C { constructor(private s: S) {}\n @Post() go(@Body() dto: SignInDto) { return this.s.signIn(dto); } }` }],
  [{ 'src/s.ts': signIn('`Login ${JSON.stringify(dto.name)}`'), 'src/c.ts': `import { S } from './s';\nimport { Body, Controller, Post } from '@nestjs/common';\n@Controller('a') export class C { constructor(private s: S) {}\n @Post() go(@Body() dto: SignInDto) { return this.s.signIn(dto); } }` }]);

const list = (cell: string) => ({ 'public/list.html': `<ul id="l"></ul><script>\nasync function go() { const rows = await (await fetch('/api/m')).json();\ndocument.querySelector('#l').innerHTML = rows.map((r) => \`<li>${cell}</li>\`).join(''); }\n</script>` });
pair('rows of an answer written as markup', by('FE-RAW-HTML-TEMPLATE'), [list('${r.name}')], [list('${escapeHtml(r.name)}'), list('${r.tags.length}'), list('row')]);

// Wrong warnings seen on ordinary projects after round 6: each safe twin next to the form that still has to be found.
pair('only a check that guards something counts as a security check', by('BE-UNAWAITED-CHECK'), [
  `async function hasPermission(u) { return (await load(u)).ok; }\nexport async function f(u) { if (!hasPermission(u)) throw new Error('no'); }`,
], [
  `async function isChanged() { return (await load()).dirty; }\nexport async function f() { if (!isChanged()) return; save(); }`,
  `async function checkAlive(url) { return (await fetch(url)).ok; }\nexport async function f(url) { if (!checkAlive(url)) return; }`,
]);
pair('basic credentials for another service are no login token of ours', by('BE-UNSIGNED-TOKEN'), [
  `${plain}function readToken(token) { return JSON.parse(Buffer.from(token, 'base64').toString()); }`,
], [
  `const exchangeToken = async (config, code) => { const pair = Buffer.from(\`\${config.clientId}:\${config.clientSecret}\`).toString('base64'); return fetch(config.tokenUrl, { headers: { Authorization: 'Basic ' + pair } }); };\nfunction readToken(token) { return JSON.parse(Buffer.from(token, 'base64').toString()); }`,
]);
pair('an end of life set next to the token', by('BE-JWT-NO-EXPIRY'), [
  `import { SignJWT } from 'jose';\nexport const mint = (id) => { const claims = { sub: id }; return new SignJWT(claims).setProtectedHeader({ alg: 'HS256' }).sign(key); };`,
], [
  `import { SignJWT } from 'jose';\nexport const mint = (id) => { const exp = soon(); const claims = { sub: id, exp }; return new SignJWT(claims).setProtectedHeader({ alg: 'HS256' }).sign(key); };`,
]);
pair('a helper that prints in a command-line script', by('BE-SENSITIVE-LOG'), [
  { 'src/server.js': `const log = (m) => console.log(m);\nexport const boot = (token) => log(\`token=\${token}\`);` },
], [
  { 'scripts/fake.js': `const log = (m) => console.log(m);\nexport const boot = (token) => log(\`token=\${token}\`);` },
]);
const mailing = (body: string) => `app.post('/m', async (req, res) => { ${body} res.end(); });`;
pair('request text in the markup of a mail', flow('TAINT-REFLECTED-XSS'), [
  mailing("const note = req.body.note; const options = { to: 'a@b.c', html: `<p>${note}</p>` }; await helper.sendMail(options);"),
], [
  mailing("const note = req.body.note; const clean = validator.escape(note); const options = { to: 'a@b.c', html: `<p>${(note && `Note: ${clean}`) || ''}</p>` }; await helper.sendMail(options);"),
  mailing("const options = { to: 'a@b.c', html: req.body.html }; await helper.sendMail(options);"),
  mailing("const id = Buffer.from(JSON.stringify([req.body.email])).toString('base64url'); const options = { to: 'a@b.c', html: `<a href=\"/x#${id}\">go</a>` }; await helper.sendMail(options);"),
]);
pair('an address refused by a call that throws', flow('TAINT-SSRF'), [
  `app.get('/f', async (req, res) => { const target = req.query.u; res.json(await (await fetch(target)).json()); });`,
  `app.get('/f', async (req, res) => { const target = req.query.u; res.status(200).json({ up: (await fetch(target)).ok }); });`,
], [
  `app.get('/f', async (req, res) => { const target = req.query.u; assertPublicUrl(target); res.json(await (await fetch(target)).json()); });`,
]);
