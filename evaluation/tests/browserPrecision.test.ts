// One pair per cause of false alarms found on maintained apps: the safe variant is silent, its dangerous twin is not.
import assert from 'node:assert/strict';
import test from 'node:test';
import { PythonLanguageAdapter } from '../../server/engine/adapters/pythonLanguageAdapter';
import { runAppSecurityContextAnalysis } from '../../server/engine/appSecurityContext';
import { runLayer2AstAnalysis } from '../../server/engine/layer2AstAnalyzer';

type Files = Record<string, string>;
const ingest = (files: Files) => Object.entries(files).map(([path, content]) => ({ path, content, size: Buffer.byteLength(content) }));
const js = (files: Files) => [...runLayer2AstAnalysis(ingest(files), 'fullstack').detections, ...runAppSecurityContextAnalysis(ingest(files), 'fullstack').detections];
const py = async (files: Files) => (await new PythonLanguageAdapter().analyze({ files: ingest(files), mode: 'fullstack' })).detections;

const ui = (body: string, more: Files = {}): Files => ({ 'public/js/list.js': body, ...more });
const escaper = "const ENTITIES = { '&': '&amp;', '<': '&lt;', '>': '&gt;' };\nfunction clean(text) { return String(text).replace(/[&<>]/g, (c) => ENTITIES[c]); }\n";
const page = (script: string): Files => ({ 'views/stats.ejs': `<div id="box"></div>\n<script>\n${script}\n</script>\n` });
const vue = (template: string, script: string): Files => ({ 'src/Row.vue': `<template>${template}</template>\n<script setup>\n${script}\n</script>\n` });
const jsx = (attribute: string, before = ''): Files => ({ 'src/View.jsx': `${before}\nexport const View = ({ note, link }) => <div><a ${attribute}>x</a></div>;\n` });
const html = (tag: string, before = ''): Files => ({ 'src/View.jsx': `${before}\nexport function View({ note }) { return <main>${tag}</main>; }\n` });
const store = (call: string): Files => ({ 'src/keep.js': `export function keep(user, session, days) { ${call} }\n` });
const express = "const express = require('express');\nconst session = require('express-session');\nconst app = express();\n";
const write = "app.post('/name', (req, res) => { db.users.update(req.session.user, req.body.name); res.end(); });\n";

const importsClean = (from: string): Files => ({
  'public/js/list.js': `import { clean } from '${from}';\nfetch('/n').then((r) => r.json()).then((note) => { box.innerHTML = clean(note.title); });`,
  'public/js/text.js': `${escaper.replace('function', 'export function')}`,
  'server/csv.js': 'export const clean = (text) => `"${String(text).trim()}"`;\n',
});

const jsPairs: [string, string, Files, Files][] = [
  ['two helpers of one name, told apart by the import', 'FE-DOM-XSS', importsClean('../../server/csv.js'), importsClean('./text.js')],
  ['a value out of the address bar, and a number', 'FE-DOM-XSS',
    ui("const params = new URLSearchParams(window.location.search);\nconst name = params.get('name');\nbox.innerHTML = `<b>${name}</b>`;"),
    ui("const params = new URLSearchParams(window.location.search);\nconst name = Number(params.get('name'));\nbox.innerHTML = `<b>${name}</b>`;")],
  ['a page object whose state is set elsewhere still names its own helpers', 'FE-DOM-XSS',
    ui(`${escaper}const Rows = { _open: null, line(r) { return \`<li>\${r.title}</li>\`; } };\nRows._open = location.hash;\nbox.innerHTML = Rows.line(row);`),
    ui(`${escaper}const Rows = { _open: null, line(r) { return \`<li>\${clean(r.title)}</li>\`; } };\nRows._open = location.hash;\nbox.innerHTML = Rows.line(row);`)],
  ['the wording helper of the project, given its own words or somebody else\'s', 'FE-DOM-XSS',
    ui("const Words = { mode: '', NEW: 'new', text(s) { return s.replace(/boat/g, (m) => m.toUpperCase()); } };\nWords.mode = row.mode;\nbox.innerHTML = `<b>${Words.text(row.title)} ${Words.NEW}</b>`;"),
    ui("const Words = { mode: '', NEW: 'new', text(s) { return s.replace(/boat/g, (m) => m.toUpperCase()); } };\nWords.mode = row.mode;\nbox.innerHTML = `<b>${Words.text('Save boat')} ${Words.NEW}</b>`;")],
  ['the project escapes with its own helper', 'FE-DOM-XSS',
    ui(`${escaper}box.innerHTML = '<b>' + row.title + '</b>';`), ui(`${escaper}box.innerHTML = '<b>' + clean(row.title) + '</b>';`)],
  ['the helper lives in another file', 'FE-DOM-XSS',
    ui('box.innerHTML = `<b>${clean(row.title)}</b>`;', { 'public/js/util.js': 'function clean(text) { return String(text).trim(); }' }),
    ui('box.innerHTML = `<b>${clean(row.title)}</b>`;', { 'public/js/util.js': escaper })],
  ['a reply is not the project function of the same name', 'FE-DOM-XSS',
    ui("const res = await fetch('/a');\nconst data = await res.text();\nbox.innerHTML = '<b>' + data + '</b>';", { 'public/js/util.js': "export const util = {\n  text() { return 'x'; },\n};" }),
    ui("import { util } from './util';\nconst data = util.text();\nbox.innerHTML = '<b>' + data + '</b>';", { 'public/js/util.js': "export const util = {\n  text() { return 'x'; },\n};" })],
  ['a function that strips one tag is not an escaper', 'FE-DOM-XSS',
    ui("const clean = (s) => s.replace(/<script>/g, '');\nbox.innerHTML = clean(row.title);"), ui("const clean = (s) => s.replace(/</g, '&lt;');\nbox.innerHTML = clean(row.title);")],
  ['rows built by a function and joined', 'FE-DOM-XSS',
    ui(`${escaper}const line = (r) => \`<li>\${r.title}</li>\`;\nbox.innerHTML = rows.map(line).join('');`),
    ui(`${escaper}const line = (r) => \`<li>\${clean(r.title)} \${r.viewCount}</li>\`;\nbox.innerHTML = rows.map(line).join('');`)],
  ['a wrapper is judged by what it is given', 'FE-DOM-XSS',
    ui("const trusted = (markup) => policy ? policy.createHTML(String(markup)) : String(markup);\nbox.innerHTML = trusted('<i>' + row.title + '</i>');"),
    ui("const trusted = (markup) => policy ? policy.createHTML(String(markup)) : String(markup);\nbox.innerHTML = trusted('<i>' + T.empty + '</i>');")],
  ['markup collected in a list or a string', 'FE-DOM-XSS',
    ui("const parts = [];\nparts.push('<p>a</p>');\nparts.push(row.title);\nbox.innerHTML = parts.join('');"),
    ui("const parts = [];\nparts.push('<p>a</p>');\nparts.push(total.toFixed(2));\nbox.innerHTML = parts.join('');")],
  ['a table of constants', 'FE-DOM-XSS',
    ui("const ICONS = { ok: '<svg></svg>' };\nICONS.other = row.icon;\nbox.innerHTML = ICONS[kind];"), ui("const ICONS = { ok: '<svg></svg>' };\nbox.innerHTML = ICONS[kind];")],
  ['a helper only ever given constants', 'FE-DOM-XSS',
    ui('function icon(path) { box.innerHTML = `<path d="${path}">`; }\nicon("M1 1"); icon(row.path);'), ui('function icon(path) { box.innerHTML = `<path d="${path}">`; }\nicon("M1 1"); icon("M2 2");')],
  ['React state is what its setter was given', 'FE-XSS-DANGEROUS-HTML',
    html('<p dangerouslySetInnerHTML={{ __html: body }} />', "const [body, setBody] = useState('');"), html('<p dangerouslySetInnerHTML={{ __html: body }} />', "const body = '<b>hello</b>';")],
  ['a style sheet runs no script', 'FE-XSS-DANGEROUS-HTML',
    html('<section dangerouslySetInnerHTML={{ __html: note }} />'), html('<style dangerouslySetInnerHTML={{ __html: note }} />')],
  ['script text without a closing tag', 'FE-XSS-DANGEROUS-HTML',
    html('<script dangerouslySetInnerHTML={{ __html: JSON.stringify(note) }} />'), html("<script dangerouslySetInnerHTML={{ __html: JSON.stringify(note).replace(/</g, '\\\\u003c') }} />")],
  ['translated text in a page script', 'FE-RAW-HTML-TEMPLATE',
    page("box.innerHTML = '<b>' + reply.message + '</b>';"), page("box.innerHTML = '<b>' + i18n.empty + '</b>' + t('stats.none');")],
  ['a value the server printed is not a constant', 'FE-RAW-HTML-TEMPLATE',
    page("const rows = <%- JSON.stringify(rows) %>;\nbox.innerHTML = `<p>${rows[0]}</p>`;"), page("const rows = ['a', 'b'];\nbox.innerHTML = `<p>${rows[0]}</p>`;")],
  ['a computed value in a component', 'FE-RAW-HTML-TEMPLATE',
    vue('<p v-html="shown" />', "const props = defineProps(['text']);\nconst shown = computed(() => props.text);"),
    vue('<p v-html="shown" />', "const props = defineProps(['text']);\nconst mark = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;');\nconst shown = computed(() => `<b>${mark(props.text)}</b>`);")],
  ['tokens and things named after them', 'FE-TOKEN-WEBSTORAGE',
    store("localStorage.setItem('session', JSON.stringify(session));"), store("localStorage.setItem('session_days', days); localStorage.setItem('last_server', session.server); localStorage.setItem('saveToken', !user.save); localStorage.setItem('auth_method', 'oauth'); localStorage.setItem('author', user.author);")],
  ['a token in a test', 'FE-TOKEN-WEBSTORAGE',
    { 'src/api.js': "localStorage.setItem('token', data.token);" }, { 'e2e/login.e2e.js': "localStorage.setItem('token', data.token);", 'src/api.test.js': "localStorage.setItem('token', data.token);" }],
  ['a new tab to a site the author picked', 'FE-TABNABBING',
    jsx('href={link} target="_blank"'), jsx('href="https://docs.example.org" target="_blank"')],
  ['a message handler that checks which window speaks', 'FE-POSTMESSAGE-ORIGIN',
    ui("window.addEventListener('message', (e) => { run(e.data); });"), ui("window.addEventListener('message', (e) => { if (e.source !== window.parent) return; run(e.data); });")],
  ['include, layout body and translations in EJS', 'FE-EJS-UNESCAPED',
    { 'views/a.ejs': '<%- post.content %>' }, { 'views/layout.ejs': "<%- content %>\n<%- include('picker', {\n  value: node.value || '',\n  t }) %>\n<%- i18nKeys.title %>" }],
  ['a constant inside a script tag', 'BE-SCRIPT-JSON-INJECTION',
    { 'src/page.js': "module.exports = (state) => `<script>var s = ${JSON.stringify(state)}</script>`;" }, { 'src/page.js': "const state = '/preview';\nmodule.exports = () => `<script>var s = ${JSON.stringify(state)}</script>`;" }],
  ['session cookie options built by a helper', 'BE-CSRF-MISSING',
    { 'app.js': `${express}app.use(session({\n  store: new Store({\n    prefix: 'x',\n  }),\n  secret: s,\n  cookie: cookieOptions()\n}));\n${write}`, 'cookie.js': "function cookieOptions() { return { secure: true }; }" },
    { 'app.js': `${express}app.use(session({\n  store: new Store({\n    prefix: 'x',\n  }),\n  secret: s,\n  cookie: cookieOptions()\n}));\n${write}`, 'cookie.js': "function cookieOptions() { return { secure: true, sameSite: 'strict' }; }" }],
  ['a lax cookie still travels with a link', 'BE-CSRF-MISSING',
    { 'app.js': `${express}app.use(session({ secret: s, cookie: cookieOptions() }));\n${write}`, 'cookie.js': "function cookieOptions() { return { sameSite: 'lax' }; }" },
    { 'app.js': `${express}app.use(session({ secret: s, cookie: cookieOptions() }));\n${write}`, 'cookie.js': "function cookieOptions() { return { sameSite: 'strict' }; }" }],
  ['an address picks from a table of constants', 'FE-RAW-HTML-TEMPLATE',
    page("const tab = location.hash;\nbox.innerHTML = `<b>${tab}</b>`;"), page("const tab = location.hash;\nconst names = { a: { t: t('list.a') }, all: { t: t('list.all') } };\nconst m = names[tab] || names.all;\nbox.innerHTML = `<b>${m.t}</b>`;")],
  ['settings of the operator', 'FE-XSS-DANGEROUS-HTML',
    html('<script dangerouslySetInnerHTML={{ __html: JSON.stringify({ name: note }) }} />'), html('<script dangerouslySetInnerHTML={{ __html: JSON.stringify({ url: URL }) }} />', "const URL = process.env.PUBLIC_URL || 'https://a.example';")],
];

for (const [name, rule, unsafe, safe] of jsPairs) {
  test(name, () => {
    assert.ok(js(unsafe).some((d) => d.ruleId === rule), 'the dangerous variant is reported');
    assert.deepEqual(js(safe).filter((d) => d.ruleId === rule).map((d) => `${d.file}:${d.line}`), [], 'the safe variant is not');
  });
}

test('bundler output is not the project’s code', () => {
  const body = 'var el = document.body;\nel.innerHTML = window.name;\n';
  assert.ok(js(ui(body)).some((d) => d.ruleId === 'FE-DOM-XSS'));
  assert.ok(!js(ui(`(() => {\n  var __create = Object.create;\n  ${body}})();\n`)).some((d) => d.ruleId === 'FE-DOM-XSS'));
});

const flask = "from flask import Flask, render_template, request\napp = Flask(__name__)\n";
const view = (value: string, template = 'a.html') => `${flask}@app.route('/a')\ndef a():\n    name = request.args.get('name')\n    return render_template('${template}', target=${value})\n`;

test('a link whose site is fixed by a constant', async () => {
  const template = '<a href="{{ target }}">go</a>';
  const found = async (value: string) => (await py({ 'app.py': `BASE_URL = 'https://a.example'\n${view(value)}`, 'templates/a.html': template })).filter((d) => d.ruleId === 'PY-TEMPLATE-XSS').length;
  assert.equal(await found('name'), 1);
  assert.equal(await found("f'{BASE_URL}/confirm/{name}'"), 0);
  assert.equal(await found("f'{name}/confirm'"), 1);
});

test('one autoescape setting is one finding', async () => {
  const found = (await py({ 'app.py': view('name', 'a.html.jinja'), 'templates/a.html.jinja': '<p>{{ target }}</p>\n<h1>{{ target }}</h1>\n\n<h2>{{ target }}</h2>\n' })).filter((d) => d.ruleId === 'PY-TEMPLATE-XSS');
  assert.equal(found.length, 1);
});

test('a stored field filled by a cleaning helper', async () => {
  const files = (body: string): Files => ({
    'app.py': `import bleach\n${flask}def as_html(text):\n    ${body}\n\n@app.route('/a')\ndef a():\n    post = load()\n    post["body"] = as_html(post["text"])\n    return render_template('a.html', post=post)\n`,
    'templates/a.html': '{% block x %}<p>{{ post.body|safe }}</p>{% endblock %}',
  });
  assert.ok((await py(files('return text'))).some((d) => d.ruleId === 'PY-TEMPLATE-XSS'));
  assert.ok(!(await py(files('return bleach.clean(text)'))).some((d) => d.ruleId === 'PY-TEMPLATE-XSS'));
});

test('a FastAPI GET behind a header token', async () => {
  const files = (more: string, who: string): Files => ({ 'app.py': `from fastapi import APIRouter, Depends, Request\nrouter = APIRouter()\n${more}@router.get('/assistant')\ndef assistant(db, ${who}):\n    db.add(make(1))\n    db.commit()\n\n@router.post('/login')\ndef login(user):\n    return authenticate(user)\n` });
  assert.ok((await py(files('def reader(request: Request):\n    return request.cookies["sid"]\n\n', 'principal: Principal'))).some((d) => d.ruleId === 'PY-CSRF'));
  assert.ok(!(await py(files('', 'principal: Principal'))).some((d) => d.ruleId === 'PY-CSRF'));
});

test('a forged request needs a cookie the browser sends along ', async () => {
  const csrf = async (files: Files) => (await py(files)).filter((d) => d.ruleId === 'PY-CSRF').length;
  const flaskApp = (route: string) => ({ 'app.py': `from flask import Flask, session\napp = Flask(__name__)\n${route}` });
  const rename = (method: string) => flaskApp(`@app.route('/boat/<int:id>', methods=['${method}'])\n@login_required\ndef rename(id):\n    boat = Boat.query.get(id)\n    boat.name = request.form['name']\n    db.session.commit()\n    return 'ok'\n`);
  assert.equal(await csrf(rename('POST')), 1);
  assert.equal(await csrf(rename('PUT')), 0);
  const fast = (option: string) => ({ 'app.py': `from fastapi import FastAPI, Request\nfrom starlette.middleware.sessions import SessionMiddleware\napp = FastAPI()\napp.add_middleware(SessionMiddleware, secret_key=KEY${option})\n@app.post('/boat')\ndef boat(request: Request):\n    save_boat(request.session['member'])\n    db.commit()\n` });
  assert.equal(await csrf(fast(", same_site='none'")), 1);
  assert.equal(await csrf(fast('')), 0);
});

test('cookies that nobody reads back sign nobody in', () => {
  const app = (token: string) => ({ 'app.js': `const express = require('express');\nconst cookieParser = require('cookie-parser');\nconst app = express();\napp.use(cookieParser());\nconst signedIn = (req, res, next) => { req.user = verify(${token}); next(); };\napp.post('/boats', signedIn, (req, res) => { db.boats.update(req.user.id, req.body.name); res.end(); });\n` });
  const missing = (files: Files) => js(files).filter((d) => d.ruleId === 'BE-CSRF-MISSING').length;
  assert.equal(missing(app("req.cookies.token || req.headers.authorization.split(' ')[1]")), 1);
  assert.equal(missing(app("req.headers.authorization.split(' ')[1]")), 0);
});

test('a password in the address of a page', async () => {
  const found = async (files: Files) => [...js(files), ...(await py(files))].filter((d) => d.cweId === 'CWE-598').length;
  const login = (from: string) => ({ 'app.js': `${express}app.all('/login', (req, res) => { const { name, password } = ${from}; res.send(check(name, password)); });` });
  assert.equal(await found(login('req.query')), 1);
  assert.equal(await found(login('req.body')), 0);
  assert.equal(await found({ 'app.js': `${express}app.delete('/boats/:password', drop);` }), 1);
  assert.equal(await found({ 'app.js': `${express}app.delete('/boats/:id', drop);` }), 0);
  const view = (from: string) => ({ 'app.py': `from flask import Flask, request\napp = Flask(__name__)\n@app.route('/login', methods=['POST'])\ndef login():\n    return check(request.${from}.get('password'))\n` });
  assert.equal(await found(view('args')), 1);
  assert.equal(await found(view('form')), 0);
});

test('the marker tokens of a language model are not credentials', async () => {
  const log = (name: string) => ({ 'app.py': `import logging\ndef load(model):\n    logging.info(f"using {model.${name}}")\n` });
  assert.ok((await py(log('access_token'))).some((d) => d.ruleId === 'PY-SECRET-LOGGING'));
  assert.ok(!(await py(log('eos_token'))).some((d) => d.ruleId === 'PY-SECRET-LOGGING'));
});

test('what the server decides itself, not the request', async () => {
  const found = async (files: Files, rule: RegExp) => [...js(files), ...(await py(files))].filter((d) => rule.test(d.ruleId)).length;
  const handler = (path: string, body: string): Files => ({ 'app.js': `${express}app.post('${path}', async (req, res) => {\n  ${body}\n});\n` });
  const flaskView = (name: string, body: string): Files => ({ 'app.py': `import secrets\nfrom flask import Flask, request, session, jsonify\napp = Flask(__name__)\n@app.route('/${name}', methods=['POST'])\ndef ${name}():\n    ${body}\n` });

  assert.equal(await found(handler('/list', "if (req.query.admin === 'true') return res.json(await all());\n  res.end();"), /CLIENT-ADMIN/), 1);
  assert.equal(await found(handler('/list', "if (req.user.role === 'admin') return res.json(await all());\n  res.end();"), /CLIENT-ADMIN/), 0);
  assert.equal(await found(handler('/list', "if (req.headers['x-admin-key'] === process.env.ADMIN_KEY) return res.json(await all());\n  res.end();"), /CLIENT-ADMIN/), 0);
  assert.equal(await found(handler('/list', 'if (req.query.admin) filter.admin = true;\n  res.json(await all(filter));'), /CLIENT-ADMIN/), 0);
  assert.equal(await found(flaskView('boats', "if request.cookies.get('is_admin') == 'true':\n        return jsonify(all_boats())\n    return jsonify([])"), /CLIENT-ADMIN/), 1);
  assert.equal(await found(flaskView('boats', "if session.get('is_admin'):\n        return jsonify(all_boats())\n    return jsonify([])"), /CLIENT-ADMIN/), 0);

  const make = "const token = crypto.randomBytes(20).toString('hex');\n  await save(token);\n  ";
  assert.equal(await found(handler('/reset-password', `${make}res.json({ token });`), /RESET-CODE/), 1);
  assert.equal(await found(handler('/reset-password', `${make}await mail(user.email, token);\n  res.json({ ok: true });`), /RESET-CODE/), 0);
  assert.equal(await found(flaskView('forgot_password', "token = secrets.token_hex(20)\n    save(token)\n    return jsonify({'token': token})"), /RESET-CODE/), 1);
  assert.equal(await found(flaskView('forgot_password', "token = secrets.token_hex(20)\n    mail(token)\n    return jsonify({'sent': True})"), /RESET-CODE/), 0);

  const move = (check: string) => handler('/transfer', `const amount = Number(req.body.amount);\n  ${check}req.user.balance -= amount;\n  await req.user.save();\n  res.end();`);
  assert.equal(await found(move(''), /NEGATIVE/), 1);
  assert.equal(await found(move('if (!(amount > 0)) return res.sendStatus(400);\n  '), /NEGATIVE/), 0);
  const pay = (check: string) => flaskView('transfer', `amount = float(request.form.get('amount', 0))\n    ${check}db.execute('UPDATE users SET balance = balance - ? WHERE id = ?', (amount, session['id']))\n    return 'ok'`);
  assert.equal(await found(pay(''), /NEGATIVE/), 1);
  assert.equal(await found(pay("if amount <= 0:\n        return 'no', 400\n    "), /NEGATIVE/), 0);

  assert.equal(await found(handler('/wallet', 'res.jsonp({ total: req.user.total });'), /JSONP/), 1);
  assert.equal(await found(handler('/wallet', 'res.json({ total: req.user.total });'), /JSONP/), 0);
});

test('what a guard a few lines up already settled', async () => {
  const xml = (guard: string): Files => ({ 'app.py': `from flask import Flask, request\nfrom lxml import etree\napp = Flask(__name__)\n@app.route('/x', methods=['POST'])\ndef x():\n    text = request.get_data(as_text=True)\n${guard}    root = etree.fromstring(text, etree.XMLParser(resolve_entities=True))\n    return root.tag\n` });
  const xxe = async (files: Files) => (await py(files)).filter((d) => d.cweId === 'CWE-611').length;
  assert.ok(await xxe(xml('')) > 0);
  assert.equal(await xxe(xml('    if "<!ENTITY" in text:\n        raise ValueError("no")\n')), 0);
  const back = (target: string, how = ", methods=['POST']"): Files => ({ 'app.py': `from flask import Flask, request, redirect\napp = Flask(__name__)\n@app.route('/x'${how})\ndef x():\n    return redirect(${target})\n` });
  const open = async (files: Files) => (await py(files)).filter((d) => d.cweId === 'CWE-601').length;
  assert.equal(await open(back("request.args['next']")), 1);
  assert.equal(await open(back("request.headers['Referer']", '')), 1);
  assert.equal(await open(back("request.headers['Referer']")), 0);
});

test('a log call that is switched off, and a pattern that finds secrets', async () => {
  const log = (flag: string): Files => ({ 'app.js': `${express}const DEBUG = ${flag};\napp.post('/in', (req, res) => {\n  DEBUG && console.log(req.body);\n  res.end();\n});\n` });
  const logs = (files: Files) => js(files).filter((d) => d.ruleId === 'BE-SENSITIVE-LOG').length;
  assert.equal(logs(log('true')), 1);
  assert.equal(logs(log('false')), 0);
  const secrets = async (value: string) => (await py({ 'app.py': `AWS_SECRET = ${value}\n` })).filter((d) => d.ruleId === 'PY-HARDCODED-SECRET').length;
  assert.equal(await secrets('"h4rbourLights77x"'), 1);
  assert.equal(await secrets('r"(?<![A-Za-z0-9])[A-Za-z0-9]{40}"'), 0);
});
