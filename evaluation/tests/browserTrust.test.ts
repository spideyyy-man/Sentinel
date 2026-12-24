import assert from 'node:assert/strict';
import test from 'node:test';
import { PythonLanguageAdapter } from '../../server/engine/adapters/pythonLanguageAdapter';
import { runAppSecurityContextAnalysis } from '../../server/engine/appSecurityContext';
import { runJsSecurityRules } from '../../server/engine/jsSecurityRules';

type Files = Record<string, string>;
const ingest = (files: Files) => Object.entries(files).map(([path, content]) => ({ path, content, size: Buffer.byteLength(content) }));
const js = (files: Files) => [
  ...runJsSecurityRules(ingest(files), { backend: true, frontend: false }),
  ...runAppSecurityContextAnalysis(ingest(files), 'fullstack').detections,
];
const py = async (files: Files) => (await new PythonLanguageAdapter().analyze({ files: ingest(files), mode: 'fullstack' })).detections;
const has = (found: { cweId?: string }[], cwe: string) => found.some((d) => d.cweId === cwe);

const one = (body: string): Files => ({ 'src/app.js': body });
const express = "const express = require('express');\nconst session = require('express-session');\nconst app = express();\napp.use(session({ secret: s, cookie: { secure: true } }));\n";
const jwt = "const jwt = require('jsonwebtoken');\n";

const jsPairs: [string, string, Files, Files][] = [
  ['named handler that reads an auth cookie', 'CWE-352',
    one("const router = require('express').Router();\nrouter.post('/profile', update);\nfunction update(req, res) { data[req.cookies.authToken] = req.body; res.end(); }"),
    one("const router = require('express').Router();\nrouter.post('/profile', update);\nfunction update(req, res) { data[req.headers.authorization] = req.body; res.end(); }")],
  ['CSRF middleware mounted after the route, another app has its own', 'CWE-352',
    one(express + "const api = express();\napi.use(csurf());\napp.post('/money', (req, res) => { pay(req.session.user); });\napp.use(csurf());"),
    one(express + "app.use(csurf());\napp.post('/money', (req, res) => { pay(req.session.user); });")],
  ['GET that writes through a collection', 'CWE-352',
    one(express + "app.get('/like/:id', (req, res) => { db.collection('likes').insert({ user: req.session.user, id: req.params.id }); res.end(); });"),
    one(express + "app.get('/item/:id', (req, res) => { const h = crypto.createHash('sha1').update(req.params.id); cache.remove(h); res.json(Object.create(null)); });")],
  ['GET logout and get-or-create are not forgeries', 'CWE-352',
    one(express + "app.get('/gift', (req, res) => { db.gifts.create({ to: req.query.to, from: req.session.user }); res.end(); });"),
    one(express + "app.get('/logout', (req, res) => { db.sessions.remove(req.params); });\napp.get('/cart', async (req, res) => res.json(await db.cart.create({ user: req.session.user })));")],
  ['GET behind a token guard', 'CWE-352',
    one(express + "app.get('/drop', (req, res) => { db.items.remove(req.query.id); res.end(req.session.user); });"),
    one(express + "function apiToken(req, res, next) { check(req.headers['x-access-token'], next); }\napp.get('/drop', apiToken, (req, res) => { db.items.remove(req.query.id); res.end(); });")],
  ['Next.js API route trusting a cookie', 'CWE-352',
    { 'pages/api/posts.js': "export default async function handler(req, res) {\n  if (req.method !== 'POST') return res.status(405).end();\n  const user = verify(req.cookies.token);\n  await runQuery(`INSERT INTO posts VALUES (${user.id})`);\n  res.end();\n}" },
    { 'pages/api/posts.js': "export default async function handler(req, res) {\n  if (req.method !== 'POST') return res.status(405).end();\n  const user = verify(req.headers.authorization);\n  await runQuery(`INSERT INTO posts VALUES (${user.id})`);\n  res.end();\n}" }],
  ['cookie-authenticated WebSocket upgrade', 'CWE-1385',
    one("server.on('upgrade', (request, socket, head) => { const u = verify(request.headers.cookie); wss.handleUpgrade(request, socket, head, done); });"),
    one("server.on('upgrade', (request, socket, head) => { if (request.headers.origin !== APP) return socket.destroy(); const u = verify(request.headers.cookie); wss.handleUpgrade(request, socket, head, done); });")],
  ['options object that allows alg none', 'CWE-347',
    one(jwt + "const options = { algorithms: ['HS256', 'none'] };\nconst o = { ...options };\njwt.verify(t, k, o);"),
    one(jwt + "const options = { algorithms: ['HS256'] };\njwt.verify(t, k, options);")],
  ['misspelt algorithms option', 'CWE-347',
    one(jwt + "jwt.verify(t, k, { algorithm: 'RS256' }, done);"),
    one(jwt + "jwt.verify(t, k, { algorithms: ['RS256'] }, done);\njwt.sign({ a: 1 }, k, { algorithm: 'RS256', expiresIn: '1h' });")],
  ['key URL taken from the token header', 'CWE-347',
    one("async function check(token) { const header = parse(token); const set = await load(header.jku); return jose.jwtVerify(token, await jose.importJWK(set)); }"),
    one("async function check(token) { const header = parse(token); if (!TRUSTED.includes(header.jku)) throw new Error('no'); const set = await load(header.jku); return jose.jwtVerify(token, await jose.importJWK(set)); }")],
  ['alg none returns the payload', 'CWE-347',
    one("function check(token) { const [header, payload] = parse(token); if (header.alg === 'none') { return payload; } return decode(token, key); }"),
    one("function check(token) { const [header, payload] = parse(token); if (header.alg === 'none') { throw new Error('unsigned'); } return verify(token, key); }")],
  ['jwt-simple algorithm chosen by the token', 'CWE-347',
    one("const { decode } = require('jwt-simple');\nconst claims = decode(token, key, false);"),
    one("const { decode } = require('jwt-simple');\nconst claims = decode(token, key, false, 'HS256');")],
  ['login flag written into an existing session', 'CWE-384',
    one("function success(session, user) { session.loggedIn = 1; }\napp.post('/graphql', (req, res, context) => { context.session.user_id = user.id; });"),
    one("function success(req, user) { req.session.regenerate(() => { req.session.loggedIn = 1; }); }\nfunction out(req) { req.session.user = null; req.session.lang = 'en'; }")],
  ['session cookie turned readable through a variable', 'CWE-614',
    one("const session = require('express-session');\nconst c = { secure: false, httpOnly: false };\napp.use(session({ secret: s, cookie: c }));"),
    one("const session = require('express-session');\nconst c = { secure: isProd, httpOnly: true };\napp.use(session({ secret: 'a secure secret', cookie: c }));")],
  ['session without a cookie option', 'CWE-614',
    one("import session from 'express-session';\napp.use(session({ secret: 'a very secure secret', resave: false }));"),
    one("import session from 'express-session';\napp.use(session(options));")],
  ['auth cookie without httpOnly', 'CWE-614',
    one("res.cookie('userAuthToken', value, { maxAge: 3600000 });"),
    one("res.cookie('userAuthToken', value, { httpOnly: true, secure: true });\nres.cookie('XSRF-TOKEN', t, { httpOnly: false });\nres.cookie('theme', v, { maxAge: 1 });")],
  ['stored password compared with the request', 'CWE-287',
    one("app.post('/login', async (req, res) => { const pw = req.body.password; const user = await find(); if (user[0].password == pw) req.session.regenerate(ok); });"),
    one("app.post('/reset', (req, res) => { const pw = req.body.password; if (pw === req.body.confirmPassword) save(); if (user.password === undefined) stop(); });")],
];

for (const [name, cwe, bad, good] of jsPairs) {
  test(`JS: ${name}`, () => {
    assert.ok(has(js(bad), cwe), 'missed');
    assert.ok(!has(js(good), cwe), 'false positive: ' + JSON.stringify(js(good).map((d) => [d.ruleId, d.line])));
  });
}

const flask = (body: string): Files => ({ 'app.py': `from flask import Flask, request, session, g\napp = Flask(__name__)\n${body}\n` });
const post = (body: string, head = '') => flask(`${head}@app.route('/profile', methods=['POST'])\ndef profile():\n${body}`);
const write = "    if 'user' not in session:\n        return 'no'\n    db.execute('UPDATE u SET e=? WHERE id=?', (request.form['email'], session['user']))\n    return 'ok'\n";
const view = (decorator: string, body: string): Files => ({ 'views.py': `from django.views.decorators.csrf import csrf_exempt\n${decorator}def change(request):\n${body}` });
const tornado = (settings: string): Files => ({ 'server.py': `import tornado.web\nclass H(tornado.web.RequestHandler):\n    def get(self):\n        self.render('a.html')\n    def post(self):\n        run(self.get_argument('cmd'))\napp = tornado.web.Application([(r'/', H)]${settings})\n` });

const pyPairs: [string, string, Files, Files][] = [
  ['cookie-session POST without CSRF protection', 'CWE-352', post(write), post(write, 'from flask_wtf import CSRFProtect\nCSRFProtect(app)\n')],
  ['commented-out session check and FastAPI bearer GET', 'CWE-352', post(write),
    { 'app.py': "from flask import Flask, request\napp = Flask(__name__)\n@app.route('/new', methods=['POST'])\ndef new():\n    #if session['user']:\n    db.commit()\n", 'api.py': "from fastapi import APIRouter, Depends\nrouter = APIRouter()\n@router.get('/status/{i}')\ndef status(i, current_user=Depends(get_current_user)):\n    db.commit()\n" }],
  ['registration only writes the session', 'CWE-352', post(write),
    post("    session.pop('user', None)\n    session['user'] = sign_in(request.form['name'], request.form['pw'])\n    if session['user']:\n        db.commit()\n")],
  ['GET page named after what its form does', 'CWE-352',
    flask("@app.route('/clear')\ndef clear():\n    db.commit()\n@app.route('/me')\ndef me():\n    return session['user']"),
    flask("@app.route('/reset')\ndef reset_page():\n    return 'POST here to reset'\n@app.route('/me')\ndef me():\n    return session['user']")],
  ['token-header API needs no CSRF token', 'CWE-352', post(write),
    post("    user = verify(request.headers['Authorization'])\n    db.execute('UPDATE u SET e=?', (request.form['email'],))\n    return 'ok'\n")],
  ['token decorator and FastAPI bearer dependency', 'CWE-352', post(write),
    { 'app.py': "from flask import Flask\napp = Flask(__name__)\n@app.route('/o', methods=['POST'])\n@token_required\ndef o(current_user):\n    db.session.commit()\n", 'api.py': "from fastapi import APIRouter, Depends\nrouter = APIRouter()\n@router.post('/x')\ndef x(current_user=Depends(get_current_user)):\n    db.commit()\n" }],
  ['JSON body cannot be sent cross-site', 'CWE-352', post(write),
    post("    db.execute('UPDATE u SET e=? WHERE id=?', (request.get_json()['email'], session['user']))\n    return 'ok'\n")],
  ['GET route that writes, in an app with and without sign-in', 'CWE-352',
    flask("@app.route('/clear')\ndef clear():\n    db.session.commit()\n    return 'ok'\n@app.route('/me')\ndef me():\n    return session['user']"),
    flask("@app.route('/clear')\ndef clear():\n    conn.commit()\n    return 'ok'")],
  ['GET route that writes', 'CWE-352',
    flask("@app.route('/disable')\ndef disable():\n    accounts.disable_mfa(session['user'])\n    return 'ok'"),
    flask("@app.route('/confirm/<token>')\ndef confirm(token):\n    db.session.commit()\n    return 'ok'\n@app.route('/list')\ndef listing():\n    return str(items.delete_marker)")],
  ['csrf_exempt view that writes, and one that only reads', 'CWE-352', view('@csrf_exempt\n', "    Vote(owner=request.user).save()\n"),
    view('@csrf_exempt\n', "    return render(request, 'a.html', {'items': Item.objects.filter(owner=request.user)})\n")],
  ['csrf_exempt view', 'CWE-352', view('@csrf_exempt\n', "    if request.method == 'POST':\n        request.user.set_password(request.POST['p'])\n"),
    view('@csrf_exempt\n', "    sig = hmac.new(KEY, request.body).hexdigest()\n    store(request.POST['event'])\n")],
  ['Django without the CSRF middleware', 'CWE-352',
    { 'settings.py': "MIDDLEWARE = [\n    'django.contrib.sessions.middleware.SessionMiddleware',\n]\n" },
    { 'settings.py': "MIDDLEWARE = [\n    'django.contrib.sessions.middleware.SessionMiddleware',\n    'django.middleware.csrf.CsrfViewMiddleware',\n]\n" }],
  ['Tornado without xsrf_cookies', 'CWE-352', tornado(', xsrf_cookies=False'), tornado(', xsrf_cookies=True')],
  ['Django session kept across login', 'CWE-384',
    { 'views.py': "def login(request):\n    user = check(request.POST['u'], request.POST['p'])\n    request.session['user_id'] = user.id\n" },
    { 'views.py': "def login(request):\n    user = check(request.POST['u'], request.POST['p'])\n    request.session.cycle_key()\n    request.session['user_id'] = user.id\n" }],
  ['token signed without exp', 'CWE-613',
    { 'a.py': "import jwt\ndef issue(u):\n    return jwt.encode({'sub': u}, KEY, algorithm='HS256')\n" },
    { 'a.py': "import jwt\ndef issue(u):\n    claims = {'sub': u}\n    claims['exp'] = later()\n    return jwt.encode(claims, KEY, algorithm='HS256')\n" }],
  ['flask-jwt token that never expires', 'CWE-613',
    { 'a.py': "from flask_jwt_extended import create_access_token\ndef issue(u):\n    return create_access_token(identity=u, expires_delta=False)\n" },
    { 'a.py': "from flask_jwt_extended import create_access_token\ndef issue(u):\n    return create_access_token(identity=u)\n" }],
  ['decode without an algorithm list', 'CWE-347',
    { 'a.py': "import jwt\ndef read(t):\n    return jwt.decode(t, KEY)\n" },
    { 'a.py': "import jwt\ndef read(t):\n    return jwt.decode(t, KEY, algorithms=['HS256'])\n" }],
  ['cookie flag disabled in a config class', 'CWE-1004',
    { 'config.py': "class Config:\n    SESSION_COOKIE_HTTPONLY = False\n" },
    { 'config.py': "class Config:\n    SESSION_COOKIE_HTTPONLY = True\n" }],
  ['hand-written session cookie header', 'CWE-1004',
    { 's.py': "def do_GET(self):\n    cookie = 'SESSIONID=%s; path=/' % sid\n    self.send_header('Set-Cookie', cookie)\n" },
    { 's.py': "def do_GET(self):\n    self.send_header('Set-Cookie', 'SESSIONID=%s; HttpOnly; Secure' % sid)\n" }],
];

for (const [name, cwe, bad, good] of pyPairs) {
  test(`Python: ${name}`, async () => {
    assert.ok(has(await py(bad), cwe), 'missed');
    const safe = await py(good);
    assert.ok(!has(safe, cwe), 'false positive: ' + JSON.stringify(safe.map((d) => [d.vulnFamily, d.line])));
  });
}
