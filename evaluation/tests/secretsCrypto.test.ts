import assert from 'node:assert/strict';
import test from 'node:test';
import { runScanPipeline } from '../../server/engine/scanOrchestrator';
import { classifyPathForIngestion, computeIngestionPriority } from '../../shared/ingestionFilter';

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
  ['src/g.js', 'const config = { jwtSecret: process.env.JWT_SECRET || "your-secret-here", apiKey: process.env.KEY || "your-api-key" };\n', [1]],
  ['deploy/app-secret.yaml', 'apiVersion: v1\nkind: Secret\nstringData:\n  client-secret: secret-key\n', []],
  ['deploy/app.yaml', 'client-secret: h4rbourLights\n', [1]],
  ['src/h.js', 'const config = { apiKey: process.env.KEY || "your-api-key" };\n', []],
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

/** `rule@confidence` of every finding of one rule, as `file:line confidence`. */
async function hits(rule: string, files: Record<string, string>) {
  return (await scan(files)).filter((f) => f.ruleId === rule).map((f) => `${f.primaryFile}:${f.primaryLine} ${f.confidence}`).sort();
}
const url = (user: string, pass: string, host: string) => `${['postgres', '//'].join(':')}${user}:${pass}@${host}:5432/shop`;
const typed = 'harbour-lamp';
const made = 'q7Vd2Lx9Zp4Rk8Tn';
const keyBody = 'QmFzZTY0Ym9keW9mYW5pbnZlbnRlZGtleXRoYXRvcGVuc25vdGhpbmc';

test('connection strings: samples and local defaults are silent, usable passwords are not', async () => {
  const db = (path: string, value: string) => hits('SEC-DB-CONN', { [path]: `const db = '${value}';\n` });
  for (const value of [url('user', 'password', 'localhost'), url('shop', 'shop', '127.0.0.1'), url('shop', 'changeme', 'localhost'), url('shop', '<password>', 'db.shop.io'), url('shop', 'your_password', 'db.shop.io'), url('user', 'pass', 'host')]) {
    assert.deepEqual(await db('src/db.js', value), [], value);
  }
  assert.deepEqual(await db('src/db.js', url('shop', typed, 'db.shop.io')), ['src/db.js:1 High']);
  assert.deepEqual(await db('src/db.js', url('admin', 'password', 'db.shop.io')), ['src/db.js:1 High']);
  assert.deepEqual(await db('src/db.js', url('shop', 'shop', 'db')), ['src/db.js:1 Medium']);
  assert.deepEqual(await db('src/db.js', url('shop', typed, 'localhost')), ['src/db.js:1 Medium']);
  assert.deepEqual(await db('scripts/test-orders.js', url('shop', typed, 'db.shop.io')), []);
  assert.deepEqual(await db('scripts/test-orders.js', url('shop', made, '203.0.113.9')), ['scripts/test-orders.js:1 High']);
});

test('private keys: the header alone is not a key', async () => {
  const key = (path: string, source: string) => hits('SEC-PRIVATE-KEY', { [path]: source });
  assert.deepEqual(await key('src/form.jsx', `<textarea placeholder="${pem}" />\n`), []);
  assert.deepEqual(await key('src/check.js', `const ok = text.startsWith('${pem}');\nconst rest = load(text);\n`), []);
  assert.deepEqual(await key('src/sign.js', `const KEY = \`${pem}\n${keyBody}\n\`;\n`), ['src/sign.js:1 High']);
  assert.deepEqual(await key('src/sign.js', `const KEY = '${pem}\\n${keyBody}\\n';\n`), ['src/sign.js:1 High']);
  assert.deepEqual(await key('config/app.yml', `key: |\n  ${pem}\n  ${keyBody}\n`), ['config/app.yml:2 High']);
  assert.deepEqual(await key('server/tls.test.js', `const KEY = \`${pem}\n${keyBody}\n\`;\n`), []);
  assert.deepEqual(await key('test/tls/server.key', `${pem}\n${keyBody}\n`), ['test/tls/server.key:1 Medium']);
});

table('names, labels and test values are not credentials', SECRET, [
  ['src/login.ts', "fail(user ? 'wrong_password' : 'unknown_email');\nfocus(email ? \"password\" : \"email\");\n", []],
  ['src/map.ts', "const fields = { password: 'sshPassword', privateKey: 'sshPrivateKey' };\n", []],
  ['src/map.ts', "const fields = { password: 'superSshPassword', privateKey: 'harbour-lamp-19' };\n", [1]],
  ['src/names.ts', "const JWT_SECRET_KEY = 'vault:jwt_secret_key';\nconst ACCESS_TOKEN = 'x-access-token';\n", []],
  ['src/names.ts', "const JWT_SECRET_KEY = 'orders_signing_value';\n", [1]],
  ['src/ai.ts', "const model = connect({ apiKey: process.env.LOCAL_API_KEY || 'ollama' });\nconst other = { apiKey: 'not-needed' };\n", []],
  ['src/ai.ts', "const model = connect({ apiKey: process.env.LOCAL_API_KEY || 'harbour-lamp-19' });\nconst db = { password: 'ollama' };\n", [1, 2]],
  ['src/forms.ts', "const labels = { secret: 'boatSources.signingSecret' };\n", []],
  ['src/config.fixture.json', '{ "password": "harbour-lamp-19" }\n', []],
  ['src/names.ts', "const VAULT_S3_SECRET_ACCESS_KEY = 'copy_s3_secret_access_key';\nconst ORDER_KEPT_PRIVATE_KEY = 'order_kept_private';\n", []],
  ['src/in.js', "const secret = 'client_secret' in body ? body.client_secret : old;\n", []],
  ['src/App.vue', '<template><form :has-password="!!user?.has_password" /></template>\n', []],
  ['app/map.py', 'ENV = {"modem_password": "ROUTER_PASSWORD", "router_password": "modem_password"}\n', []],
  ['app/map.py', 'CFG = {"modem_password": "harbour-lamp-19"}\n', [1]],
  ['src/i18n_messages.json', '{ "login.password": "Passwort-Feld" }\n', []],
  ['src/hint.js', "const apiKey = 'llk_...';\nmap.accessToken = 'pk.eyJ1Ijoic2FtcGxlIn0.c3ludGhldGlj';\n", []],
  ['db/staff.sql', "INSERT INTO employee VALUES (1,'1953-09-02','Ann','Field');\n", []],
  ['scripts/test-login.js', "const password = 'harbour-lamp-19';\n", []],
  ['scripts/test-login.js', "const API_KEY = '5z8u643rrzaq85f5ou2jtlxog';\n", [1]],
  ['src/routes/test-mail.js', "const password = 'harbour-lamp-19';\n", [1]],
  ['src/app/docs/page.js', "const apiKey = 'harbour-lamp-19';\nconst JWT_SECRET = 'harbour-lamp-19';\n", [2]],
  ['app/tests.py', "User.objects.create_user('ann', password='harbour')\n", []],
  ['app/users.py', "User.objects.create_user('ann', password='harbour')\n", [1]],
]);

test('settings that switch off certificate checks', async () => {
  const tls = (path: string, source: string) => hits('CFG-TLS-DISABLED', { [path]: source });
  assert.deepEqual(await tls('src/probe.js', 'const s = tls.connect({ host, rejectUnauthorized: false }, () => {\n  report(s.getPeerCertificate());\n});\n'), []);
  assert.deepEqual(await tls('scripts/test-api.js', 'const agent = new https.Agent({ rejectUnauthorized: false });\n'), []);
  assert.deepEqual(await tls('src/pay.js', '// never use rejectUnauthorized: false\nconst agent = new https.Agent({ rejectUnauthorized: false });\n'), ['src/pay.js:2 High']);
  assert.deepEqual(await tls('src/db.js', "if (sslmode === 'require') {\n  pool.ssl = { rejectUnauthorized: false };\n}\n"), ['src/db.js:2 Medium']);
  assert.deepEqual(await tls('src/db.js', 'if (secure) {\n  pool.ssl = { rejectUnauthorized: false };\n}\n'), ['src/db.js:2 High']);
  assert.deepEqual(await tls('src/pg.js', "const ssl = mode === 'require' ? { rejectUnauthorized: false } : undefined;\n"), ['src/pg.js:1 Medium']);
});

test('committed .env files: placeholders and switches are not secrets', async () => {
  const env = (path: string, source: string) => hits('CFG-COMMITTED-ENV', { [path]: source });
  assert.deepEqual(await env('.env.local', `API_KEY=xxx\nACCESS_KEY_MODE=on\nDATABASE_URL=${url('shop', 'shop', 'localhost')}\n`), []);
  assert.deepEqual(await env('.env.local', 'API_KEY=xxx\nJWT_SECRET=harbour-lamp\n'), ['.env.local:2 High']);
});

test('images that run as root are one piece of advice, and only when nothing drops the rights', async () => {
  const root = 'FROM node:22\nCMD ["node", "a.js"]\n';
  assert.deepEqual(await hits('INFRA-DOCKER-ROOT', { Dockerfile: root, 'worker/Dockerfile': root, 'Dockerfile.dockerignore': 'node_modules\n', 'Dockerfile.e2e': root }), ['Dockerfile:3 Medium']);
  assert.deepEqual(await hits('INFRA-DOCKER-ROOT', { Dockerfile: 'FROM node:22\nCOPY start.sh /start.sh\nENTRYPOINT ["/start.sh"]\n', 'start.sh': '#!/bin/sh\nexec su-exec node "$@"\n' }), []);
  assert.deepEqual(await hits('INFRA-DOCKER-ROOT', { Dockerfile: 'FROM node:22\nCOPY start.sh /start.sh\nENTRYPOINT ["/start.sh"]\n', 'start.sh': '#!/bin/sh\n# no gosu here\nexec node "$@"\n' }), ['Dockerfile:4 Medium']);
});

test('lockfiles: a workspace has one, and packages without one are reported together', async () => {
  const pkg = (name: string, extra = '') => `{"name":"${name}"${extra},"dependencies":{"left-pad":"^1.0.0"}}\n`;
  const root = { 'package.json': pkg('shop', ',"workspaces":["apps/*"]'), 'apps/web/package.json': pkg('web') };
  assert.deepEqual(await hits('SC-MISSING-LOCKFILE', { ...root, 'bun.lock': '{}\n' }), []);
  assert.deepEqual(await hits('SC-MISSING-LOCKFILE', root), ['package.json:1 Medium']);
  assert.deepEqual(await hits('SC-MISSING-LOCKFILE', { 'package.json': pkg('shop'), 'yarn.lock': '# yarn lockfile v1\n', 'tools/x/package.json': pkg('x') }), ['tools/x/package.json:1 Medium']);
  const star = (name: string) => `{"name":"shop","dependencies":{"${name}":"*"}}\n`;
  assert.deepEqual(await hits('SC-WILDCARD-VERSION', { 'package.json': star('web'), 'web/package.json': pkg('web') }), []);
  assert.deepEqual(await hits('SC-WILDCARD-VERSION', { 'package.json': star('left-pad') }), ['package.json:1 Medium']);
});

test('middleware mounted on one path has no order to get wrong', async () => {
  const app = (line: string) => hits('CFG-CTX-MIDDLEWARE', { 'src/app.js': `const express = require('express');\nconst app = express();\napp.get('/a', show);\n${line}\n` });
  assert.deepEqual(await app("app.use('/b', cors(), routes);\napp.use(`/c`, cors(), routes);"), []);
  assert.deepEqual(await app('app.use(helmet());'), ['src/app.js:4 High']);
});

test('short ids that name a job are not short secrets', async () => {
  const short = (path: string, source: string) => hits('BE-SHORT-SECRET', { [path]: source });
  assert.deepEqual(await short('app/jobs.py', 'def start_reset():\n    return {\n        "task_id": f"job_{uuid.uuid4().hex[:8]}",\n    }\n'), []);
  assert.deepEqual(await short('app/jobs.py', 'reset_token = f"R-{uuid.uuid4().hex[:6]}"\n'), ['app/jobs.py:1 High']);
});

test('fallback secrets count in the app, not in the scripts that test it', async () => {
  const line = "process.env.SESSION_SECRET = process.env.SESSION_SECRET || 'harbour-lamp-19';\n";
  assert.deepEqual(await hits('CFG-CTX-SECRET', { 'scripts/test-server.js': line }), []);
  assert.equal((await hits('CFG-CTX-SECRET', { 'src/server.js': line })).length, 1);
});

test('the anonymous key of a hosted backend is public', async () => {
  const token = (role: string) => ['eyJhbGciOiJIUzI1NiJ9', Buffer.from(JSON.stringify({ iss: 'backend', role })).toString('base64url'), 'c3ludGhldGljLXNpZ25hdHVyZQ'].join('.');
  assert.deepEqual(await hits('SEC-SIGNED-TOKEN', { 'src/client.js': `connect('${token('anon')}');\n` }), []);
  assert.deepEqual(await hits('SEC-SIGNED-TOKEN', { 'src/client.js': `connect('${token('service_role')}');\n` }), ['src/client.js:1 High']);
});

test('a large project keeps the files that say its packages are locked', () => {
  for (const name of ['bun.lock', 'pnpm-workspace.yaml', 'pnpm-lock.yaml']) assert.ok(computeIngestionPriority(name) < computeIngestionPriority('src/server.ts'), name);
});
