import test from 'node:test';
import assert from 'node:assert/strict';
import { PythonLanguageAdapter } from '../../server/engine/adapters/pythonLanguageAdapter';
import { runLayer2AstAnalysis } from '../../server/engine/layer2AstAnalyzer';
import { runLayer3SourceToSink } from '../../server/engine/layer3SourceToSink';

const file = (path: string, content: string) => ({ path, content, size: Buffer.byteLength(content) });
const js = (files: Record<string, string>) => runLayer3SourceToSink(Object.entries(files).map(([p, c]) => file(p, c)), 'fullstack').detections
  .filter((d) => /AUTHZ|IDOR/.test(d.ruleId)).map((d) => `${d.ruleId} ${d.file.split('/').pop()}`);

const GUARDS = `const jwt = require('jsonwebtoken');
exports.signedIn = (req, res, next) => { try { req.member = jwt.verify(req.headers.authorization, process.env.KEY); } catch (e) { return res.sendStatus(401); } next(); };
exports.chiefOnly = (req, res, next) => { if (!req.member || req.member.role !== 'admin') return res.sendStatus(403); next(); };
`;
const APP = (mount: string) => `const express = require('express');\nconst { signedIn, chiefOnly } = require('./guards');\nconst app = express();\n${mount}\napp.listen(1);\n`;
const boats = (routes: string) => `const router = require('express').Router();\nconst { signedIn, chiefOnly } = require('./guards');\nconst Boat = require('./boat');\n${routes}\nmodule.exports = router;\n`;
const project = (mount: string, routes: string) => js({ 'src/app.js': APP(mount), 'src/guards.js': GUARDS, 'src/boats.js': boats(routes), 'src/boat.js': 'module.exports = {};' });

test('an unguarded change next to guarded routes; a guard at the mount covers the whole router', () => {
  const routes = "router.get('/', signedIn, async (req, res) => res.json(await Boat.find({ owner: req.member.id })));\nrouter.post('/launch', async (req, res) => { await Boat.create({ name: req.body.name }); res.json({}); });";
  assert.ok(project("app.use('/boats', require('./boats'));", routes).includes('BE-MISSING-AUTHZ boats.js'));
  assert.deepEqual(project("app.use('/boats', signedIn, chiefOnly, require('./boats'));", routes), []);
});

test('a change by client key that never looks at the caller, and one whose helper compares the owner', () => {
  const change = (body: string) => `const load = async (id, member) => { const b = await Boat.findById(id); if (b.owner !== member.id) throw new Error('forbidden'); return b; };\nrouter.post('/rename', signedIn, async (req, res) => { ${body} res.json({}); });`;
  const mount = "app.use('/boats', require('./boats'));";
  assert.ok(project(mount, change('await Boat.updateOne({ _id: req.body.boatId }, { name: req.body.name });')).some((d) => /IDOR/.test(d)));
  assert.deepEqual(project(mount, change('const b = await load(req.body.boatId, req.member); await b.save();')), []);
});

test('admin page with a sign-in only, unless that sign-in is the staff one', () => {
  const page = "router.get('/admin/list', signedIn, async (req, res) => res.json(await Boat.find()));";
  const mount = "app.use(require('./boats'));";
  assert.ok(project(mount, `${page}\nrouter.get('/mine', signedIn, async (req, res) => res.json(await Boat.find({ owner: req.member.id })));`).includes('BE-MISSING-AUTHZ boats.js'));
  assert.deepEqual(project(mount, `${page}\nrouter.get('/mine', chiefOnly, async (req, res) => res.json(await Boat.find()));`.replace('signedIn, async', 'signedIn, chiefOnly, async')), []);
});

test('a reset route anyone can call, on a router kept in a class', () => {
  const app = (guard: string) => ({
    'src/app.js': APP("app.use('/', new (require('./tools'))().router);\napp.get('/me', signedIn, (req, res) => res.json(req.member));"),
    'src/guards.js': GUARDS,
    'src/tools.js': `const { signedIn, chiefOnly } = require('./guards');\nclass Tools { constructor() { this.router = require('express').Router(); this.router.all('/reset', ${guard}Tools.wipe); } static async wipe(req, res) { await db.collection('boats').deleteMany({}); res.end(); } }\nmodule.exports = Tools;\n`,
  });
  assert.ok(js(app('')).includes('BE-MISSING-AUTHZ tools.js'));
  assert.deepEqual(js(app('chiefOnly, ')), []);
});

test('NestJS: routes covered by a middleware list, and a handler that ignores the caller its siblings use', () => {
  const nest = (remove: string) => js({
    'src/boat.module.ts': "export class BoatModule { configure(consumer) { consumer.apply(AuthMiddleware).forRoutes({ path: 'boats', method: RequestMethod.POST }, { path: 'boats/:id', method: RequestMethod.DELETE }); } }",
    'src/boat.controller.ts': `import { BoatService } from './boat.service';\n@Controller('boats')\nexport class BoatController {\n  constructor(private readonly boats: BoatService) {}\n  @Post()\n  add(@Member('id') me: number, @Body() dto: BoatDto) { return this.boats.add(me, dto); }\n  ${remove}\n}`,
    'src/boat.service.ts': 'export class BoatService {\n  constructor(private readonly repo: Repository<Boat>) {}\n  add(me: number, dto) { return this.repo.save({ me, ...dto }); }\n  remove(id: string) { return this.repo.delete({ id }); }\n  removeOwn(id: string, me: number) { return this.repo.delete({ id, owner: me }); }\n}',
  });
  assert.ok(nest("@Delete(':id')\n  remove(@Param('id') id: string) { return this.boats.remove(id); }").some((d) => /IDOR/.test(d)));
  assert.deepEqual(nest("@Delete(':id')\n  remove(@Param('id') id: string, @CurrentUser('id') me: number) { return this.boats.removeOwn(id, me); }"), []);
});

test('membership change through a signed-in action wrapper needs a role check', () => {
  const action = (check: string) => js({
    'src/guard.ts': "export function asUser(schema, action) { return async (state, form) => { const user = await getUser(); if (!user) throw new Error('not signed in'); return action(schema.parse(form), user); }; }",
    'src/actions.ts': `'use server';\nimport { asUser } from './guard';\nexport const removeCrewMember = asUser(schema, async (data, user) => {\n  const crew = await crewOf(user.id);\n  ${check}\n  await db.delete(members).where(and(eq(members.id, data.memberId), eq(members.crewId, crew.id)));\n});\nconst row = { role: 'captain' };\n`,
  });
  assert.ok(action('').includes('BE-MISSING-AUTHZ actions.ts'));
  assert.deepEqual(action("if (crew.role !== 'captain') return { error: 'no' };"), []);
});

test('the tenant the client names wins over the one of the session', () => {
  const service = (line: string) => js({ 'src/s.ts': `export class S { add(dto, user) { const crewOf = ${line}; return this.repo.save({ ...dto, crewOf }); } }` });
  assert.ok(service('dto.tenantId ?? user.tenantId').some((d) => /IDOR/.test(d)));
  assert.deepEqual(service('user.tenantId ?? defaults.tenantId'), []);
});

const py = async (files: Record<string, string>) => (await new PythonLanguageAdapter().analyze({ files: Object.entries(files).map(([p, c]) => file(p, c)), mode: 'fullstack' }))
  .detections.filter((d) => /IDOR|ACCESS|MASS/.test(d.ruleId)).map((d) => `${d.ruleId}:${d.line}`);
const FLASK = (routes: string, head = '') => `from flask import Flask, Blueprint, request, session, redirect, abort, jsonify
app = Flask(__name__)
${head}
@app.route("/mine")
def mine():
    if "uid" not in session:
        return redirect("/login")
    return jsonify(db.execute("SELECT * FROM boats WHERE owner = ?", (session["uid"],)).fetchall())

@app.route("/mine/add", methods=["POST"])
def add_mine():
    if "uid" not in session:
        return redirect("/login")
    db.execute("INSERT INTO boats (name, owner) VALUES (?, ?)", (request.form["name"], session["uid"]))
    return redirect("/mine")

${routes}
`;

test('Python: unguarded change in a project with a sign-in, and a before_request that covers it', async () => {
  const route = '@app.route("/boats/rename", methods=["POST"])\ndef rename():\n    db.execute("UPDATE boats SET name = ? WHERE id = ?", (request.form["name"], request.form["id"]))\n    return "ok"\n';
  assert.ok((await py({ 'app.py': FLASK(route) })).some((d) => /ACCESS|IDOR/.test(d)));
  const hook = '@app.before_request\ndef gate():\n    if session.get("role") != "admin":\n        abort(403)\n';
  assert.deepEqual(await py({ 'app.py': FLASK(route, hook) }), []);
  // No sign-in anywhere: public by design.
  assert.deepEqual(await py({ 'app.py': `from flask import Flask, request\napp = Flask(__name__)\n${route}` }), []);
});

test('Python: a signed-in change by request id that never asks whose record it is', async () => {
  const route = (where: string) => `@app.route("/boats/scrap")\ndef scrap():\n    if not session.get("uid"):\n        return redirect("/login")\n    db.execute("DELETE FROM boats WHERE id = ?${where}\n    return "ok"\n`;
  assert.ok((await py({ 'app.py': FLASK(route('", (request.args.get("boat"),))')) })).some((d) => /IDOR/.test(d)));
  assert.deepEqual(await py({ 'app.py': FLASK(route(' AND owner = ?", (request.args.get("boat"), session["uid"]))')) }), []);
});

test('Python: admin view behind a sign-in decorator only', async () => {
  const view = (check: string) => ({
    'fleet/models.py': 'from django.db import models\nclass Sailor(models.Model):\n    is_admin = models.BooleanField()\n',
    'fleet/guard.py': `from django.shortcuts import redirect\ndef known(view):\n    def inner(request, *args):\n        if not request.session.get("sailor")${check}:\n            return redirect("/login")\n        return view(request, *args)\n    return inner\n`,
    'fleet/urls.py': 'from django.urls import path\nfrom fleet import views\nurlpatterns = [path("admin/sailors", views.sailors), path("home", views.home)]\n',
    'fleet/views.py': 'from django.shortcuts import render\nfrom fleet.guard import known\nfrom fleet.models import Sailor\n\n@known\ndef sailors(request):\n    return render(request, "all.html", {"all": Sailor.objects.all()})\n\n@known\ndef home(request):\n    return render(request, "home.html", {"me": request.session["sailor"]})\n',
  });
  assert.ok((await py(view(''))).some((d) => /ACCESS/.test(d)));
  assert.deepEqual(await py(view(' or not request.session["sailor"].is_admin')), []);
});

test('Python: a role picked from the request and stored', async () => {
  const route = (role: string) => `@app.route("/join", methods=["POST"])\ndef join():\n    data = request.get_json()\n    role = ${role}\n    db.execute("INSERT INTO sailors (name, role) VALUES (?, ?)", (data["name"], role))\n    return "ok"\n`;
  assert.ok((await py({ 'app.py': FLASK(route('data.get("role", "crew")')) })).some((d) => /MASS/.test(d)));
  assert.deepEqual((await py({ 'app.py': FLASK(route('"crew"')) })).filter((d) => /MASS/.test(d)), []);
});

test('Python: a page that greets the signed-in visitor is not a private record', async () => {
  const page = '@app.route("/boat/<int:boat_id>")\ndef boat(boat_id):\n    row = db.execute("SELECT * FROM boats WHERE id = ?", (boat_id,)).fetchone()\n    return jsonify({"boat": row, "me": session.get("uid")})\n';
  assert.deepEqual(await py({ 'app.py': FLASK(page) }), []);
});

test('handlers wrapped in asyncHandler are followed', () => {
  const app = (check: string) => js({
    'src/app.js': APP("app.use('/boats', require('./boats'));"), 'src/guards.js': GUARDS,
    'src/boats.js': "const router = require('express').Router();\nconst { signedIn } = require('./guards');\nconst { scrap } = require('./yard');\nrouter.route('/:id').delete(signedIn, scrap);\nmodule.exports = router;\n",
    'src/yard.js': `const wrap = require('express-async-handler');\nconst Boat = require('./boat');\nconst scrap = wrap(async (req, res) => { ${check} await Boat.findByIdAndDelete(req.params.id); res.json({}); });\nmodule.exports = { scrap };\n`,
    'src/boat.js': 'module.exports = {};',
  });
  assert.ok(app('').some((d) => /IDOR/.test(d)));
  assert.deepEqual(app("const b = await Boat.findById(req.params.id); if (b.owner !== req.member.id) return res.sendStatus(403);"), []);
});

const decided = (handler: string, path = '/join') => runLayer3SourceToSink([file('src/app.js', APP(`app.post('${path}', async (req, res) => { ${handler} res.json({}); });`)), file('src/guards.js', GUARDS)], 'fullstack').detections
  .filter((d) => /MASS|PRICE/.test(d.ruleId)).map((d) => d.ruleId);

test('a role from the body stored at sign-up, unless it is checked', () => {
  assert.deepEqual(decided('const { name, role } = req.body; await db.query("INSERT INTO sailors (name, role) VALUES ($1, $2)", [name, role]);'), ['BE-MASS-ASSIGNMENT']);
  assert.deepEqual(decided('const rank = req.body.role; await Sailor.create({ name: req.body.name, role: rank });'), ['BE-MASS-ASSIGNMENT']);
  assert.deepEqual(decided('const { name, role } = req.body; if (!["crew", "cook"].includes(role)) return res.sendStatus(400); await db.query("INSERT INTO sailors (name, role) VALUES ($1, $2)", [name, role]);'), []);
});

test('the order total the client states, and one computed from stored prices', () => {
  assert.deepEqual(decided('const { lines, total } = req.body; await Order.create({ lines, total });', '/checkout'), ['BE-CLIENT-PRICE']);
  assert.deepEqual(decided('const { boatId, total } = req.body; const boat = await Boat.findById(boatId); if (boat.price !== total) return res.sendStatus(400); await Order.create({ boatId, total });', '/checkout'), []);
});

test('a DTO merged into the stored record, unless the pipe strips unknown fields', () => {
  const nest = (pipe: string) => runLayer3SourceToSink([
    file('src/main.ts', `app.useGlobalPipes(new ValidationPipe(${pipe}));`),
    file('src/sailor.service.ts', '@Injectable()\nexport class SailorService {\n  constructor(private readonly repo: Repository<Sailor>) {}\n  async update(id: number, dto: SailorDto) {\n    const found = await this.repo.findOne(id);\n    return this.repo.save(Object.assign(found, dto));\n  }\n}'),
  ], 'fullstack').detections.filter((d) => /MASS/.test(d.ruleId)).length;
  assert.equal(nest(''), 1);
  assert.equal(nest('{ whitelist: true }'), 0);
});

test('body spread into a record: the owner set after it, and a body schema of the route', () => {
  const found = (code: string) => runLayer2AstAnalysis([file('src/r.js', code)], 'fullstack').detections.filter((d) => /MASS/.test(d.ruleId)).length;
  assert.equal(found("app.post('/sailors', (req, res) => { const next = { id: 1, ...req.body }; sailorAccounts.push(next); res.json({}); });"), 1);
  assert.equal(found("app.post('/boats', auth, async (req, res) => { const b = new Boat({ ...req.body, owner: req.user.id }); await b.save(); res.json({}); });"), 0);
  assert.equal(found("app.post('/boats', { schema: { body: BoatSchema } }, async (request, reply) => { await boatRepo.create(request.body); return {}; });"), 0);
});

test('Python: order total from the form', async () => {
  const route = (total: string) => `@app.route("/checkout", methods=["POST"])\ndef checkout():\n    if "uid" not in session:\n        return redirect("/login")\n    total = ${total}\n    db.execute("INSERT INTO orders (sailor, total) VALUES (?, ?)", (session["uid"], total))\n    return "ok"\n`;
  const found = async (total: string) => (await new PythonLanguageAdapter().analyze({ files: [file('app.py', FLASK(route(total)))], mode: 'fullstack' })).detections.filter((d) => /PRICE/.test(d.ruleId)).length;
  assert.equal(await found('request.form.get("total")'), 1);
  assert.equal(await found('basket_total(session["uid"])'), 0);
});

test('fastify hook in autohooks, and an inline sign-in with public pages in front of a class router', () => {
  const hook = "export default async function (fastify) { fastify.addHook('onRequest', async (request, reply) => { if (!request.session.user) reply.unauthorized('sign in'); }); }";
  const boatsRoute = "export default async function (fastify) { fastify.post('/', async (request) => fastify.repo.create({ name: request.body.name, by: request.session.user.id })); fastify.get('/mine', { preHandler: (request, reply) => request.isAuthenticated(reply) }, async (request) => fastify.repo.find(request.session.user.id)); fastify.post('/log', async () => { await fastify.repo.save({ at: 1 }); return {}; }); }";
  assert.deepEqual(js({ 'src/api/autohooks.ts': hook, 'src/api/boats/index.ts': boatsRoute }), []);
  assert.deepEqual(js({ 'src/api/boats/index.ts': boatsRoute }), ['BE-MISSING-AUTHZ index.ts']);

  const pages = (where: string) => js({
    'app.js': "const express = require('express');\nconst session = require('cookie-session');\nconst boats = require('./routes/boats');\nconst app = express();\napp.use(function (req, res, next) { if (req.session && req.session.sailor) { req.sailor = JSON.parse(req.session.sailor); return next(); } if (isPublic(req.path)) return next(); return res.status(403).end(); });\napp.use('/boats', boats);\napp.listen(1);\n",
    'routes/boats.js': "const express = require('express');\nconst BoatStore = require('../db/boats');\nclass Boats {\n  constructor() { this.router = express.Router(); this.router.post('/scrap/:id', Boats.scrap); return this.router; }\n  static async scrap(req, res) { const n = await BoatStore.deleteOne(Number(req.params.id)" + (where && ', req.sailor.id') + "); res.locals.note = 'gone'; res.redirect('/?n=' + n); }\n}\nmodule.exports = new Boats();\n",
    'db/boats.js': "class BoatStore { static deleteOne(id, sailor) { return db.result('DELETE FROM boats WHERE id = $1" + where + "', [id, sailor]); } }\nmodule.exports = BoatStore;\n",
  });
  assert.ok(pages('').some((d) => /IDOR/.test(d)));
  assert.deepEqual(pages(' AND owner_id = $2'), []);
});

test('a list one version of the API guards and another leaves open', () => {
  const mount = "app.use('/', require('./boats'));";
  const open = "router.get('/v1/logbooks', async (req, res) => res.json(await Boat.find({})));";
  assert.ok(project(mount, `router.get('/v2/logbooks', signedIn, async (req, res) => res.json(await Boat.find({ owner: req.member.id })));\n${open}`).includes('BE-MISSING-AUTHZ boats.js'));
  assert.deepEqual(project(mount, `router.get('/v2/harbours', signedIn, async (req, res) => res.json(await Boat.find({ owner: req.member.id })));\n${open}`), []);
});

test('the owner of a new record named by the client', () => {
  const mount = "app.use('/', require('./boats'));";
  const add = (owner: string) => project(mount, `router.post('/add', signedIn, async (req, res) => { const { name, ownerId } = req.body; await Boat.create({ name, ${owner} }); res.json({}); });`);
  assert.deepEqual(add('ownerId'), ['BE-BOLA-IDOR boats.js']);
  assert.deepEqual(add('ownerId: req.member.id'), []);
});

test('Python 3.14 except clauses do not hide a file', async () => {
  const route = '@app.route("/boats/scrap", methods=["POST"])\ndef scrap():\n    try:\n        db.execute("DELETE FROM boats WHERE id = ?", (request.form["id"],))\n    except ValueError, KeyError, TypeError:\n        return "bad"\n    return "ok"\n';
  assert.ok((await py({ 'app.py': FLASK(route) })).some((d) => /ACCESS|IDOR/.test(d)));
});

test('Python: a redirect target matched against a same-site pattern', async () => {
  const found = async (pattern: string) => (await new PythonLanguageAdapter().analyze({ mode: 'fullstack', files: [file('app.py', `import re\nfrom flask import Flask, request, redirect\napp = Flask(__name__)\n\ndef local(target, fallback):\n    if not target or not re.match(r"${pattern}", target):\n        return fallback\n    return target\n\n@app.route("/go")\ndef go():\n    return redirect(local(request.args.get("to"), "/"))\n`)] })).detections.filter((d) => /REDIRECT/.test(d.ruleId)).length;
  assert.equal(await found('^/[a-z]+'), 0);
  assert.equal(await found('^/'), 1);
});

test('Python: the same pattern in front of a link in a template', async () => {
  const found = async (pattern: string) => (await new PythonLanguageAdapter().analyze({ mode: 'fullstack', files: [
    file('templates/back.html', '<a href="{{ back }}">Back</a>'),
    file('app.py', `import re\nfrom flask import Flask, request, render_template\napp = Flask(__name__)\n\ndef local(target, fallback):\n    if not target or not re.match(r"${pattern}", target):\n        return fallback\n    return target\n\n@app.route("/go")\ndef go():\n    return render_template("back.html", back=local(request.args.get("to"), "/"))\n`)] })).detections.filter((d) => /XSS/.test(d.ruleId)).length;
  assert.equal(await found('^/[a-z]+'), 0);
  assert.equal(await found('.*'), 1);
});
