import test from 'node:test';
import assert from 'node:assert/strict';
import { recordOwners } from '../../server/engine/recordOwners';
import { isNotShipped } from '../../server/engine/filePurpose';
import { namesACredential } from '../../server/engine/hardcodedCredentials';
import { runLayer2AstAnalysis } from '../../server/engine/layer2AstAnalyzer';
import { runLayer3SourceToSink } from '../../server/engine/layer3SourceToSink';

const file = (path: string, content: string) => ({ path, content, size: Buffer.byteLength(content) });
const shared = (path: string, content: string, code: string) => recordOwners([file(path, content)]).shared(code);

test('records with an owner, through another record, and without one', () => {
  const py = `class User(Base):\n    __tablename__ = "users"\n    id = Column(Integer)\n    password_hash = Column(String)\n\nclass Vendor(Base):\n    id = Column(Integer)\n    name = Column(String)\n\nclass Bill(Base):\n    id = Column(Integer)\n    vendor_id = Column(ForeignKey("vendors.id"))\n\nclass Trip(Base):\n    id = Column(Integer)\n    user_id = Column(ForeignKey("users.id"))\n\nclass Stop(Base):\n    id = Column(Integer)\n    trip_id = Column(ForeignKey("trips.id"))\n`;
  assert.equal(shared('app/models.py', py, 'row = db.query(Bill).get(bill_id)'), true);
  assert.equal(shared('app/models.py', py, 'def bill(id, user: User):\n    return db.query(Bill).get(id)'), true);
  assert.equal(shared('app/models.py', py, 'row = db.query(Trip).get(trip_id)'), false);
  assert.equal(shared('app/models.py', py, 'row = db.query(Stop).get(stop_id)'), false);
  assert.equal(shared('app/models.py', py, 'row = db.query(User).get(user_id)'), false);
  assert.equal(shared('app/models.py', py, 'row = db.query(Bill).get(1)\ndb.execute("SELECT * FROM elsewhere")'), false);
  assert.equal(shared('app/models.py', py, 'row = load(bill_id)'), false);
});

test('where strangers sign up, a shared record may be read but not changed without a check', () => {
  const files = [file('db/schema.sql', 'CREATE TABLE prices (id INT, amount INT);'), file('src/auth.js', "router.post('/register', register);")];
  assert.equal(recordOwners(files).shared("db.query('SELECT * FROM prices WHERE id = $1')"), true);
  assert.equal(recordOwners(files).shared("db.query('DELETE FROM prices WHERE id = $1')"), false);
  assert.equal(recordOwners(files.slice(0, 1)).shared("db.query('DELETE FROM prices WHERE id = $1')"), true);
});

test('the same from SQL, Prisma, Drizzle and Mongoose', () => {
  const sql = 'CREATE TABLE users (id INT, email TEXT);\nCREATE TABLE prices (id INT, amount INT);\nCREATE TABLE orders (id INT, user_id INT REFERENCES users(id));';
  assert.equal(shared('db/schema.sql', sql, "db.query('SELECT * FROM prices WHERE id = $1')"), true);
  assert.equal(shared('db/schema.sql', sql, "db.query('SELECT * FROM orders WHERE id = $1')"), false);
  const prisma = 'model Harbour {\n  id Int @id\n  name String\n}\nmodel Note {\n  id Int @id\n  authorId Int\n}\n';
  assert.equal(shared('prisma/schema.prisma', prisma, 'prisma.harbour.findUnique({ where: { id } })'), true);
  assert.equal(shared('prisma/schema.prisma', prisma, 'prisma.note.findUnique({ where: { id } })'), false);
  const drizzle = "export const harbours = pgTable('harbours', { id: serial('id'), name: text('name') });\nexport const notes = pgTable('notes', { id: serial('id'), userId: integer('user_id') });";
  assert.equal(shared('src/schema.ts', drizzle, 'db.select().from(harbours).where(eq(harbours.id, id))'), true);
  assert.equal(shared('src/schema.ts', drizzle, 'db.select().from(notes).where(eq(notes.id, id))'), false);
  const mongoose = "const s = new Schema({ name: String });\nmodule.exports = mongoose.model('Harbour', s);\nconst n = new Schema({ owner: { type: ObjectId, ref: 'User' } });\nmongoose.model('Note', n);";
  assert.equal(shared('src/models.js', mongoose, 'Harbour.findById(req.params.id)'), true);
  assert.equal(shared('src/models.js', mongoose, 'Note.findById(req.params.id)'), false);
});

test('query fields cannot carry an operator when the query string is not parsed into objects', () => {
  const app = (setting: string, read: string) => runLayer3SourceToSink([file('docs/lab.md', "Use `app.set('query parser', 'simple')`."), file('src/app.js', `const express = require('express');\nconst Boat = require('./boat');\nconst app = express();\n${setting}\napp.get('/x', async (req, res) => {\n  ${read}\n});`)], 'fullstack').detections.filter((d) => d.ruleId === 'TAINT-NOSQL-INJECTION').length;
  for (const read of ['res.json(await Boat.findOne({ name: req.query.name }));', 'const { name } = req.query;\n  res.json(await Boat.findOne({ name }));']) {
    assert.equal(app('', read), 1);
    assert.equal(app("app.set('query parser', 'simple');", read), 0);
  }
  assert.equal(app("app.set('query parser', 'simple');", 'res.json(await Boat.findOne({ name: req.body.name }));'), 1);
});

test('what counts as a stored sign-in, a test file and a setting name', () => {
  const stored = (line: string) => runLayer2AstAnalysis([file('src/app.js', line)], 'frontend').detections.some((d) => d.ruleId === 'FE-TOKEN-WEBSTORAGE');
  assert.equal(stored("localStorage.setItem('session', JSON.stringify(session));"), true);
  assert.equal(stored("localStorage.setItem('access_token', data.token);"), true);
  assert.equal(stored('sessionStorage.setItem(LIBRARY_SESSION_KEY, JSON.stringify(next));'), false);
  assert.equal(stored('sessionStorage.setItem(sessionKey, JSON.stringify(record));'), false);
  assert.equal(isNotShipped('tooling/checkout-smoke.mjs'), true);
  assert.equal(isNotShipped('server/.env.tests'), true);
  assert.equal(isNotShipped('src/smokeAlarm.ts'), false);
  assert.equal(namesACredential('SETTING_MEDIA_API_KEY', 'media_api_key'), true);
  assert.equal(namesACredential('API_KEY', 'media_api_key_9'), false);
});
