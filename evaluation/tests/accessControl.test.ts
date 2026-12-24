import test from 'node:test';
import assert from 'node:assert/strict';
import { runLayer2AstAnalysis } from '../../server/engine/layer2AstAnalyzer';
import { runLayer3SourceToSink } from '../../server/engine/layer3SourceToSink';

const file = (path: string, content: string) => ({ path, content, size: Buffer.byteLength(content) });
const AUTH = `import jwt from 'jsonwebtoken';
export const authenticate = (req, res, next) => { req.user = jwt.verify(req.headers.authorization, process.env.KEY); next(); };
export const authorize = (...roles) => (req, res, next) => { if (!roles.includes(req.user.role)) return res.sendStatus(403); next(); };
`;
const project = (routes: string, controller: string, routeFile = 'src/thing.routes.ts') => [
  file('src/auth.ts', AUTH),
  file(routeFile, `import { Router } from 'express';\nimport { authenticate, authorize } from './auth';\nimport * as c from './thing.controller';\nconst router = Router();\n${routes}\nexport default router;\n`),
  file('src/thing.controller.ts', `import Thing from './thing.model';\n${controller}`),
];
const scan = (files: ReturnType<typeof project>) => runLayer3SourceToSink(files, 'fullstack').detections.map((d) => d.ruleId);
const access = (files: ReturnType<typeof project>) => scan(files).filter((id) => /AUTHZ|IDOR|MASS/.test(id));

const removeById = 'export const remove = async (req, res) => { await Thing.findByIdAndDelete(req.params.id); res.json({}); };';
const create = 'export const create = async (req, res) => { res.json(await Thing.create({ name: req.body.name })); };';
const adminRoute = "router.get('/all', authenticate, authorize('admin'), c.list);";
const list = 'export const list = async (req, res) => { res.json(await Thing.find()); };';

test('a lookup by id on an imported model is an object-level flaw unless the caller scopes it', () => {
  assert.ok(access(project("router.delete('/:id', authenticate, c.remove);", removeById)).includes('BE-BOLA-IDOR'));
  const scoped = 'export const remove = async (req, res) => { await Thing.deleteOne({ _id: req.params.id, ownerId: req.user.id }); res.json({}); };';
  assert.deepEqual(access(project("router.delete('/:id', authenticate, c.remove);", scoped)), []);
});

test("a role literal handed to a guard factory restricts the route", () => {
  assert.deepEqual(access(project("router.delete('/:id', authenticate, authorize('admin'), c.remove);", removeById)), []);
});

test('shared records changed with sign-in only, while other routes require a role', () => {
  const unsafe = project(`${adminRoute}\nrouter.post('/', authenticate, c.create);`, `${list}\n${create}`);
  assert.ok(access(unsafe).includes('BE-MISSING-AUTHZ'));
  const guarded = project(`${adminRoute}\nrouter.post('/', authenticate, authorize('admin'), c.create);`, `${list}\n${create}`);
  assert.deepEqual(access(guarded), []);
  // No roles anywhere: every signed-in user is meant to create.
  assert.deepEqual(access(project("router.post('/', authenticate, c.create);", create)), []);
  // The record belongs to the caller.
  const own = 'export const create = async (req, res) => { res.json(await Thing.create({ name: req.body.name, ownerId: req.user.userId })); };';
  assert.deepEqual(access(project(`${adminRoute}\nrouter.post('/', authenticate, c.create);`, `${list}\n${own}`)), []);
});

test('administrative route that only requires a signed-in user', () => {
  assert.ok(access(project("router.get('/admin/stats', authenticate, c.list);", list)).includes('BE-MISSING-AUTHZ'));
  assert.deepEqual(access(project("router.get('/admin/stats', authenticate, authorize('admin'), c.list);", list)), []);
});

test('record owner taken from the body of a signed-in request', () => {
  const unsafe = 'export const create = async (req, res) => { res.json(await Thing.create({ text: req.body.text, author: req.body.user })); };';
  assert.ok(access(project("router.post('/', authenticate, c.create);", unsafe)).includes('BE-MASS-ASSIGNMENT'));
  const safe = 'export const create = async (req, res) => { res.json(await Thing.create({ text: req.body.text, author: req.user.userId })); };';
  assert.deepEqual(access(project("router.post('/', authenticate, c.create);", safe)), []);
});

test('chained route() registration inside an exported setup function', () => {
  const files = [
    file('src/auth.ts', AUTH),
    file('src/routes.js', "const { authenticate } = require('./auth');\nmodule.exports = function (app) {\n  const c = require('./controller');\n  app.use(authenticate);\n  app.route('/thing/:id').get(c.read).delete(c.remove);\n};\n"),
    file('src/controller.js', "const Thing = require('./model');\nexports.read = async (req, res) => { res.json({}); };\nexports.remove = async (req, res) => { await Thing.deleteOne({ _id: req.params.id }); res.json({}); };\n"),
  ];
  assert.ok(access(files).includes('BE-BOLA-IDOR'));
});

test('request body minus a few ids is still mass assignment', () => {
  const rules = (body: string) => runLayer2AstAnalysis([file('src/c.ts', `export const h = async (req, res) => { ${body} };`)], 'fullstack')
    .detections.filter((d) => d.ruleId === 'BE-MASS-ASSIGNMENT').length;
  assert.ok(rules('const { _id, ...safe } = req.body; await User.create(safe);') > 0);
  assert.ok(rules('const user = await User.findById(req.user.id); const { _id, ...safe } = req.body; Object.assign(user, safe);') > 0);
  assert.equal(rules('const { role, isAdmin, ...safe } = req.body; await User.create(safe);'), 0);
  assert.equal(rules('const options = {}; const { _id, ...safe } = req.body; Object.assign(options, safe);'), 0);
});

test('a reset token is its own authorisation, and an owner compared by name is a check', () => {
  const byToken = 'export const reset = async (req, res) => { await Thing.findOneAndUpdate({ resetToken: req.params.token }, {}); res.json({}); };';
  assert.deepEqual(access(project("router.post('/reset/:token', authenticate, c.reset);", byToken)), []);
  const checked = 'export const read = async (req, res) => { const t = await Thing.findById(req.params.id); if (String(t.owner) !== req.user.id) return res.sendStatus(404); res.json(t); };';
  assert.deepEqual(access(project("router.get('/:id', authenticate, c.read);", checked)), []);
});

test('one route, one finding: the object-level one', () => {
  const found = access(project(`${adminRoute}\nrouter.delete('/:id', authenticate, c.remove);`, `${list}\n${removeById}`));
  assert.deepEqual(found, ['BE-BOLA-IDOR']);
});

const layer2 = (rule: string, code: string, path = 'src/c.ts') => runLayer2AstAnalysis([file(path, code)], 'fullstack').detections.filter((d) => d.ruleId === rule);

test('a client value that replaces a server value is reported, an optional input is not', () => {
  const found = (line: string) => layer2('FS-CLIENT-TRUSTED-SENSITIVE-FIELDS', `export const h = async (req, res) => { const product = await Product.findById(1); ${line} };`).length;
  assert.ok(found("const price = typeof req.body.price === 'number' ? req.body.price : product.price;") > 0);
  assert.ok(found("await Order.create({ paymentStatus: req.body.paymentStatus || 'pending' });") > 0);
  assert.equal(found('const price = req.body.price || 0;'), 0);
  assert.equal(found('const price = product.price;'), 0);
});

test('NestJS: admin area with sign-in only, and a user record read without a guard', () => {
  const guards = 'export class AdminGuard {}\n';
  const controller = (base: string, decorators: string) => `${guards}@Controller('${base}')\nexport class C {\n  ${decorators}\n  handle(@Param('id') id: string) { return this.s.run(id); }\n}\n@Controller('other')\nexport class D { @Post() @UseGuards(AuthGuard) save() {} }\n`;
  const found = (base: string, decorators: string) => layer2('BE-MISSING-AUTHZ', controller(base, decorators)).length;
  assert.ok(found('admin', "@Put(':id')\n  @UseGuards(AuthGuard)") > 0);
  assert.equal(found('admin', "@Put(':id')\n  @UseGuards(AuthGuard, AdminGuard)"), 0);
  assert.ok(found('users', "@Get(':id')") > 0);
  assert.equal(found('users', "@Get(':id')\n  @UseGuards(AuthGuard)"), 0);
  assert.equal(found('articles', "@Get(':id')"), 0);
});

test('a current-password check authorises acting on that account', () => {
  const change = 'export const update = async (req, res) => { const t = await Thing.findById(req.params.id); if (!(await bcrypt.compare(req.body.password, t.password))) return res.sendStatus(401); await Thing.updateOne({ _id: req.params.id }, { note: req.body.note }); res.json({}); };';
  assert.deepEqual(access(project("router.put('/:id', authenticate, c.update);", change)), []);
});
