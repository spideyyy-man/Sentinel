import assert from 'node:assert/strict';
import test from 'node:test';
import { runScanPipeline } from '../../server/engine/scanOrchestrator';
import { classifyPathForIngestion } from '../../shared/ingestionFilter';

const SECRET = [259, 321, 798];
const CRYPTO = [256, 326, 327, 328, 759, 760, 916];
const RANDOM = [330, 335, 337, 338, 340];
const TIMING = [208];

async function scan(files: Record<string, string>) {
  const list = Object.entries(files).map(([path, content]) => ({ path, content, size: Buffer.byteLength(content) }));
  const result = await runScanPipeline(
    { projectName: 't', sourceType: 'folder', sourceLabel: 't', files: list, totalFilesSeen: list.length, skippedFiles: 0, skippedReasons: [], totalBytes: 0 },
    'fullstack',
    { fastMode: true, osvOptions: { offlineMode: true }, onlinePyPiOsvLookup: false },
  );
  return result.findings;
}

async function lines(path: string, content: string, cwes: number[]) {
  const found = await scan({ [path]: content });
  return [...new Set(found.filter((f) => cwes.includes(Number(/\d+/.exec(f.cweId ?? '')?.[0]))).map((f) => f.primaryLine))].sort((a, b) => a - b);
}

/** Each case: the file, its source, and the lines that must be reported (empty for the safe counter-case). */
function table(title: string, cwes: number[], cases: [string, string, number[]][]) {
  test(title, async () => {
    for (const [path, source, expected] of cases) assert.deepEqual(await lines(path, source, cwes), expected, `${path}: ${source}`);
  });
}

const pem = ['-----BEGIN', 'PRIVATE KEY-----'].join(' ');
const jwt = ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiJzeW50aGV0aWMifQ', 'c3ludGhldGljLXNpZ25hdHVyZQ'].join('.');

test('key material files are ingested', () => {
  for (const p of ['certs/server.key', 'certs/server.pem']) assert.equal(classifyPathForIngestion(p).accepted, true, p);
});

table('committed keys and tokens', SECRET, [
  ['certs/server.key', `${pem}\nMIIsynthetic\n`, [1]],
  ['certs/server.pem', '-----BEGIN CERTIFICATE-----\nMIIsynthetic\n', []],
  ['scripts/seed.sh', `curl -H 'Authorization: Bearer ${jwt}' http://localhost/api\n`, [1]],
  ['scripts/call.sh', 'curl -H "Authorization: Bearer $TOKEN" http://localhost/api\n', []],
]);

table('literal compared, defaulted or passed where a credential goes', SECRET, [
  ['src/a.ts', "if (adminKey !== 'letmein42') deny();\n", [1]],
  ['src/b.ts', "if (req.query.secret === 'open-sesame-9') allow();\n", [1]],
  ['src/c.ts', "if (field === 'password') mask();\nif (input.type !== 'password') x();\nif (typeof secret !== 'string') x();\nif (token === 'undefined') x();\nif (event.key === 'Escape') x();\nif (authType === 'api_key') x();\n", []],
  ['src/d.js', 'const config = { jwtSecret: process.env.JWT_SECRET || "not-a-real-one-77" };\n', [1]],
  ['src/e.js', 'const config = { jwtSecret: process.env.JWT_SECRET || "" , apiKey: process.env.KEY ?? undefined };\n', []],
  ['src/f.js', 'const user = jwt.verify(req.headers.authorization.split(" ")[1], "Sample-signing-9")\n', [1]],
  ['src/g.js', 'const user = jwt.verify(req.headers.authorization.split(" ")[1], process.env.JWT_KEY)\n', []],
  ['src/h.js', "var token = 'synthetic_f8ed84e8f41e4146403dd4a6bbcea5e418d23a9';\n", [1]],
  ['src/i.js', "const token = 'Bearer';\nconst token2 = 'identifier-for-the-parser';\n", []],
  ['src/j.js', "new S3({ accessKeyId: id, secretAccessKey: 'SYNTHETICKEY123', sessionToken: '998877' });\n", [1]],
  ['src/k.js', "new S3({ secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY });\n", []],
  ['src/l.js', "// secret for production: 'S4mpleOnly9'\nrun();\n", [1]],
  ['src/m.js', "// password: 'password'\n// secret: 'your-secret'\nrun();\n", []],
]);

table('seeded accounts', SECRET, [
  ['app/db.js', "db.run(`INSERT INTO users (id, username, password, role) VALUES (1, 'amy', 'sample-pw-1', 'admin')`);\n", [1]],
  ['app/db.py', 'cur.execute("INSERT INTO Users VALUES(2,\'amy\',\'sample@1\')")\n', [1]],
  ['app/ok.js', "db.run(`INSERT INTO users (id, username, password) VALUES (?, ?, ?)`);\ndb.run(`INSERT INTO products (name, colour) VALUES ('lamp', 'red')`);\ndb.run(`INSERT INTO users (name, role) VALUES ('amy', 'admin')`);\n", []],
  ['app/seed.py', "rows = [('amy', 'a@x.test', hash_password('sample-pw-2'), 'admin')]\n", [1]],
  ['app/seed_ok.py', "digest = hash_password(form.password)\nother = hash_password(os.environ['SEED_PW'])\n", []],
  ['app/users.py', 'SEED_USERS = [("amy", "amy12345"), ("bo", "bo123456")]\n', [1]],
  ['app/fields.py', 'FIELDS_USERS = [("username", "Username"), ("password", "Password")]\n', []],
  ['app/chat.js', "const users = [{ name: 'user', password: 'pwd' }];\n", [1]],
  ['app/fake.py', "u = User(email='john@example.test',\n         username='john',\n         password='password',\n         confirmed=True)\n", [3]],
  ['app/labels.js', "const labels = { username: 'username', password: 'password' };\n", []],
  ['app/mail.ts', "createTransport({ auth: { user: 'mailer',\n pass: 'mailer-pw' } });\n", [2]],
  ['app/mail_ok.ts', "createTransport({ auth: { user: cfg.user,\n pass: cfg.pass } });\n", []],
]);

table('container and text configuration', SECRET, [
  ['Dockerfile', "FROM node:20\nARG JWT_SECRET=sample-signing-key\nENV MYSQL_ROOT_PASSWORD SamplePassWord\nRUN echo 'root:sample123' | chpasswd\n", [2, 3, 4]],
  ['docker/Dockerfile', 'FROM node:20\nARG JWT_SECRET\nENV JWT_SECRET=${JWT_SECRET}\nENV MYSQL_PASSWORD_FILE /run/secrets/db\nRUN echo "root:$ROOT_PW" | chpasswd\n', []],
  ['client_cred.txt', 'client-id: abc\nclient-secret: Zq81LmNe4RtYu29aPx07Vb53\n', [2]],
  ['notes.txt', 'password: see the vault\nsecret: changeme\n', []],
  ['.env', 'DB_HOST=localhost\nDATABASE_PASSWORD=sample-db-pw\nJWT_SECRET=sample-jwt-key\n', [3]],
  ['.env.example', 'DATABASE_PASSWORD=sample-db-pw\n', []],
]);

table('weak password hashing and key sizes', CRYPTO, [
  ['app.py', "h = generate_password_hash(data['password'], method='md5')\n", [1]],
  ['ok.py', "h = generate_password_hash(data['password'])\ng = generate_password_hash(p, method='pbkdf2:sha256')\n", []],
  ['lower.js', "let keypair = new nodeRSA({ b: 512 });\n", [1]],
  ['index.js', "const k = new NodeRSA({ b: 512, format: 'pkcs8' });\n", [1]],
  ['gen.js', "crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });\n", [1]],
  ['gen_ok.js', "crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\nconst k = new NodeRSA({ b: 4096 });\nchart({ b: 12 });\n", []],
  ['rsa.py', 'key = RSA.generate(1024)\n', [1]],
  ['rsa_ok.py', 'key = RSA.generate(3072)\n', []],
  ['g.py', 'code = "".join([str(secrets.randbelow(10)) for _ in range(4)])\nuser.reset_password_code = "".join([str(secrets.randbelow(10)) for _ in range(4)])\n', [2]],
  ['h.py', 'user.reset_password_code = secrets.token_urlsafe(32)\nsuffix = str(uuid.uuid4())[0:6]\n', []],
  ['i.py', 'def generate_token():\n    return str(uuid.uuid4())[0:6]\n', [2]],
  ['lib/auth.js', 'export function login(user, password) {\n  if (user.password === password) {\n    return user;\n  }\n}\n', [2]],
  ['lib/form.js', 'if (form.password === form.confirmPassword) ok();\nif (user.password === undefined) x();\n', []],
  ['lib/commented.js', '// Vulnerability: no password hashing\nif (user.password === password) ok();\n', [2]],
  ['lib/hashed.js', "const bcrypt = require('bcrypt');\nif (user.password === password) legacy();\n", []],
]);

table('predictable values used for security', RANDOM, [
  ['a.js', 'function makeToken(id) {\n  return Math.random().toString(36).slice(2) + id;\n}\n', [2]],
  ['b.js', 'function shuffle(items) {\n  return Math.random() - 0.5;\n}\n', []],
  ['c.ts', "const token = faker.random.number(99999).toString().padStart(5, '0');\n", [1]],
  ['d.ts', 'const name = faker.random.word();\n', []],
  ['e.py', 'def generate_referral_code():\n    return "".join(random.choice(chars) for _ in range(8))\n', [2]],
  ['f.py', 'def pick_colour():\n    return random.choice(colours)\n\ndef status_code_sample():\n    return random.choice([200, 404])\n', []],
  ['code.py', 'def _generate_code():\n    return "".join(random.choice(chars) for _ in range(8))\n', [2]],
  ['bar.py', 'def generate_barcode():\n    return "".join(random.choice(digits) for _ in range(8))\n', []],
  ['j.js', 'app.use(session({ genid: function (req) {\n  return req.session.uid + "_" + Date.now();\n} }));\n', [1]],
  ['k.js', 'app.use(session({ genid: () => crypto.randomUUID() }));\n', []],
]);

table('timing-unsafe signature comparison', TIMING, [
  ['hook.js', "const digest = crypto.createHmac('sha256', key).update(body).digest('hex');\nif (signature !== digest) reject();\n", [2]],
  ['safe.js', "const digest = crypto.createHmac('sha256', key).update(body).digest('hex');\nif (!crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(digest))) reject();\n", []],
  ['hook.py', 'digest = hmac.new(key, body, "sha256").hexdigest()\nif signature != digest:\n    abort(401)\n', [2]],
  ['safe.py', 'digest = hmac.new(key, body, "sha256").hexdigest()\nif not hmac.compare_digest(signature, digest):\n    abort(401)\n', []],
]);

const seeds = "INSERT INTO members (login, password) VALUES (?, ?)";
table('credentials judged by value and use', SECRET, [
  ['config/mail.json', '{\n  "smtpPassword": "this_is_not_a_real_one"\n}\n', []],
  ['config/mail.json', '{\n  "smtpPassword": "Winter-Harbour-19"\n}\n', [2]],
  ['config/mail.yml', 'smtp:\n  password: "please_set_this_to_a_long_random_value"\n', []],
  ['src/reply.js', "res.json({ 'Password': 'Changed.' });\n", []],
  ['config/pay.json', '{\n  "secretKey": "PK_XXXXXXXX_ab12"\n}\n', []],
  ['src/people.js', "const people = [\n  { login: 'ann', password: '$2b$12$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUV0123456789a' },\n];\n", []],
  ['src/people.js', "const people = [\n  { login: 'ann', password: 'harbour-19' },\n];\n", [2]],
  ['src/widget.js', "const API_KEY = '.widget-toggle';\n", []],
  ['app/tests.py', "account.set_password('bird')\n", []],
  ['app/cli.py', "account.set_password('bird')\n", [1]],
  ['webpack.config.js', "process.env.SESSION_SECRET = 'buildonly';\n", []],
  ['server.js', "process.env.SESSION_SECRET = 'buildonly';\n", [1]],
  ['app/forms.py', "HINT = \"A valid password: 'Sunny-Day-7'\"\n", []],
  ['app/api.py', 'def change():\n    \"\"\"\n    Body: {"name": "ann", "password": "harbour-19"}\n    \"\"\"\n    return 1\n', []],
  ['app/api.py', 'BODY = {"name": "ann", "password": "harbour-19"}\n', [1]],
  ['app/tok.py', 'import jwt\ndef make(name, cfg):\n    return jwt.encode({"sub": name, "is_admin": False}, cfg.KEY)\n', []],
  ['src/tok.js', "module.exports = (id, name) => jwt.sign({ id, name }, 'harbour-19');\n", [1]],
  ['smoke.mjs', "await post('/login', {\n  form: { email: 'ann@site.test', password: 'harbour-19' },\n});\n", []],
]);

table('accounts seeded with a known password', SECRET, [
  ['app/setup.py', `ROWS = [\n    ('ann', 'harbour-19'),\n    ('ben', 'lighthouse-4'),\n]\ncur.executemany("${seeds}", ROWS)\n`, [2, 3]],
  ['app/setup.py', `cur.execute("${seeds}", ('ann', 'harbour-19'))\n`, [1]],
  ['app/setup.py', `cur.execute("${seeds}", (name, digest))\nflash("saved", "success")\n`, []],
  ['app/setup.py', `@app.route("/in", methods=["GET", "POST"])\ndef a(): pass\n@app.route("/up", methods=["GET", "POST"])\ndef b():\n    cur.execute("${seeds}", (name, digest))\n`, []],
  ['app/setup.js', `const add = db.prepare('${seeds}');\nadd.run('ann', digest('x'));\nadd.run('ben', hash('lighthouse-4'));\n`, [3]],
  ['db/seed.sql', "INSERT INTO members (login, password) VALUES\n('ann', 'harbour-19'),\n('ben', 'lighthouse-4');\n", [2, 3]],
  ['db/seed.sql', "INSERT INTO members (login, password_hash) VALUES\n('ann', '$2b$12$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUV0123456789a');\n", [2]],
  ['.env.example', 'JWT_SECRET=q7Vd2Lx9Zp4Rk8Tn3Wm6Yc1Hb5Js0GfA\n', [1]],
  ['.env.example', 'JWT_SECRET=choose_a_long_random_string_of_letters_1\n', []],
  ['src/door.js', "if (username === 'visitor' && password === 'password') open();\n", [1]],
  ['src/door.js', "if (username === row.username && password === entered) open();\n", []],
  ['app/keys.py', "KEY = b'0123456789abcdef'\n", [1]],
  ['app/keys.py', "KEY = b'orders:'\n", []],
]);

table('a single unsalted digest of a password', CRYPTO, [
  ['src/h.js', "const { createHash } = require('crypto');\nconst h = (password) => createHash('sha256').update(password).digest('hex');\n", [2]],
  ['src/h.js', "const { createHash } = require('crypto');\nconst h = (password, salt) => createHash('sha256').update(password).update(salt).digest('hex');\n", []],
  ['src/h.js', "const { createHash } = require('crypto');\nconst h = (file) => createHash('sha256').update(file).digest('hex');\n", []],
  ['app/h.py', "import hashlib\ndef h(password):\n    return hashlib.sha256(password.encode()).hexdigest()\n", [3]],
  ['app/h.py', "import hashlib\ndef h(password, salt):\n    return hashlib.sha256(salt + password.encode()).hexdigest()\n", []],
  ['app/h.py', "import hashlib\ndef hash_pass(value):\n    m = hashlib.md5()\n    m.update(value)\n    return m.hexdigest()\n", [3]],
  ['app/tls.py', "import ssl\nctx = ssl.create_default_context()\nctx.options &= ~ssl.OP_NO_TLSv1\n", [3]],
  ['app/tls.py', "import ssl\nctx = ssl.create_default_context()\nctx.options |= ssl.OP_NO_TLSv1\n", []],
]);

table('random values that protect nothing', RANDOM, [
  ['app/demo.py', "import random\nWORDS = ['harbour', 'lighthouse']\ndef sample_password():\n    return random.choice(WORDS)\n", []],
  ['app/demo.py', "import random\npassword = make(length=random.randint(20, 40))\n", []],
  ['app/demo.py', "import random\nreferrer = random.choice(sites)\n", []],
  ['app/demo.py', "import random\nreset_token = random.randint(1000, 9999)\n", [2]],
]);

test('literal values never appear in evidence', async () => {
  const found = await scan({ 'app/db.py': 'cur.execute("INSERT INTO Users VALUES(2,\'amy\',\'sample@1\')")\nSEED_USERS = [("amy", "amy12345"), ("bo", "bo123456")]\nif admin_key != "letmein42": pass\n' });
  assert.ok(found.length >= 3);
  assert.doesNotMatch(JSON.stringify(found), /sample@1|amy12345|bo123456|letmein42/);
});
