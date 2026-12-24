import assert from 'node:assert/strict';
import test from 'node:test';
import { PythonLanguageAdapter } from '../../server/engine/adapters/pythonLanguageAdapter';
import { runJsSecurityRules } from '../../server/engine/jsSecurityRules';
import { runLayer3SourceToSink } from '../../server/engine/layer3SourceToSink';
import type { IngestedFile } from '../../shared/types';

const files = (sources: Record<string, string>) =>
  Object.entries(sources).map(([path, content]) => ({ path, content, size: content.length, extension: path.slice(path.lastIndexOf('.')), isBinary: false })) as unknown as IngestedFile[];
const rules = (sources: Record<string, string>) => runJsSecurityRules(files(sources), { backend: true, frontend: true });
const taint = (body: string, head = '') => runLayer3SourceToSink(files({
  'src/app.js': `const express = require('express');\nconst app = express();\n${head}\napp.get('/x', (req, res) => {\n  ${body}\n});`,
}), 'fullstack').detections;
const count = (list: { ruleId: string }[], rule: RegExp) => list.filter((d) => rule.test(d.ruleId)).length;

/** [vulnerable, safe] pairs: the rule must report the first and stay silent on the second. */
const pairs = (find: (source: string) => number, cases: [string, string][]) => {
  for (const [bad, good] of cases) {
    assert.ok(find(bad) > 0, `missed: ${bad}`);
    assert.equal(find(good), 0, `false alarm: ${good}`);
  }
};

test('request text reaching a logger through a variable or property is log injection', () => {
  assert.equal(count(taint(`const email: string = req.body;\n  this.log.debug('find ' + email);`), /SENSITIVE-LOG/), 0);
  pairs((body) => count(taint(body), /LOG-INJECTION/), [
    [`const name = req.body.name;\n  console.log('login ' + name);`, `const name = req.body.name.replace(/[\\r\\n]/g, '');\n  console.log('login ' + name);`],
    [`const { term } = req.query;\n  logger.info(term);`, `const n = Number(req.query.term);\n  logger.info(n);`],
    [`const id = req.params.id;\n  console.log(\`deleting \${id}\`);`, `const id = req.params.id;\n  logger.info('deleting', { id });`],
    [`console.log(req.file.originalname);`, `console.log(JSON.stringify(req.body.note));`],
    [`this.logger.debug(\`search \${req.query.q}\`);`, `this.logger.debug(\`count \${req.query.q.length}\`);`],
  ]);
});

test('an express-ws message and a regular-expression capture stay request text', () => {
  const ws = "const enableWs = require('express-ws')(app);\napp.ws('/w', (ws, req) => ws.on('message', (msg) => { const e = JSON.parse(msg); console.log(e.id); }));";
  assert.equal(count(taint('res.end();', ws), /LOG-INJECTION/), 1);
  assert.equal(count(taint(`const url = req.body.content.match(/(http.*)/)[1];\n  console.log('found ' + url);`), /LOG-INJECTION/), 1);
});

test('a helper that logs what it is handed carries the request into the log', () => {
  const head = `function audit(name) { console.log('User logged in: ' + name); }`;
  assert.equal(count(taint(`audit(req.body.username);`, head), /LOG-INJECTION/), 1);
  assert.equal(count(taint(`audit('system');`, head), /LOG-INJECTION/), 0);
});

test('secrets named by their suffix, whole sessions and account records are sensitive in logs', () => {
  pairs((code) => count(rules({ 'src/a.js': code }), /SENSITIVE-LOG/), [
    [`console.log('got ' + jwtToken);`, `console.log('next ' + nextPageToken);`],
    [`console.log(req.cookies.userAuthToken);`, `console.log(req.cookies.theme);`],
    [`logger.debug(process.env.private_key);`, `logger.debug(process.env.NODE_ENV);`],
    [`console.log(JSON.stringify(req.headers['x-access-token']));`, `console.log(req.headers['user-agent']);`],
    [`console.log(req.session);`, `console.log(req.session.id !== undefined);`],
    ['const u = {}; u.password = req.body.password; console.log(JSON.stringify(u));', 'const u = {}; u.name = req.body.name; console.log(JSON.stringify(u));'],
    ['db.user.findOne({}).then((user) => { console.log(user); });', 'const items = db.item.findAll().then((items) => { db.user.findOne({}).then(() => {}); console.log(items); });'],
    [`async function f() { const account = await User.findById(1); console.log(account); }`, `async function f() { const account = await Product.findById(1); console.log(account); }`],
    [`class A { run(password) { this.logger.debug(\`with \${password}\`); } }`, `class A { run(user) { this.logger.debug(\`with \${user.name}\`); } }`],
  ]);
});

test('a query value sent as the whole body is HTML; an object or typed response is not', () => {
  pairs((body) => count(taint(body), /XSS/), [
    [`res.send(req.query.text);`, `res.json(req.query.text);`],
    [`res.status(200).send(req.params.term);`, `res.type('text/plain').send(req.params.term);`],
    [`const t = req.query.t;\n  res.send(t);`, `res.send(req.body);`],
  ]);
});

test('the request object as template locals, and a compiled request template', () => {
  assert.equal(count(taint(`res.render('account', req.body);`), /TEMPLATE/), 1);
  assert.equal(count(taint(`res.render('account', { name: req.body.name });`), /TEMPLATE/), 0);
  const head = `const dot = require('dot');`;
  assert.ok(count(taint(`dot.compile(req.query.tpl)();`, head), /CODE|SSTI|TEMPLATE/) > 0);
  assert.equal(count(taint(`dot.compile('<b>{{=it.a}}</b>')(req.query);`, head), /CODE|SSTI|TEMPLATE/), 0);
});

test('markup built around a value and inserted into the DOM', () => {
  const page = (script: string) => ({ 'views/a.html': `<div></div>\n<script>\n${script}\n</script>` });
  pairs((script) => count(rules(page(script)), /RAW-HTML|DOM-XSS/), [
    [`fetch('/a').then((r) => r.json()).then((o) => { var title = o.title; $('#g').append(\`<i>\${title}</i>\`); });`, `fetch('/a').then((r) => r.json()).then((o) => { $('#g').append(\`<i></i>\`).text(o.title); });`],
    [`socket.on('m', function (d) { $('#log').append('<br>' + d.text); });`, `socket.on('m', function (d) { $('#log').append('<br>' + $('<div/>').text(d.text).html()); });`],
    [`var c = $('#in').val();\n$list.append('<li>' + c + '</li>');`, `var c = $('#in').val();\n$list.append('<li>' + escapeHtml(c) + '</li>');`],
    [`$.get('/a', function (d) { document.getElementById('x').innerHTML = '<b>' + d.name + '</b>'; });`, `$.get('/a', function (d) { document.getElementById('x').innerHTML = '<b>saved</b>'; });`],
    [`var u = new URLSearchParams(location.search).get('next');\nif (u) window.location = u;`, `var u = '/home';\nif (u) window.location = u;`],
    [`var id = {{ user.id }};\n{% if x %}\n$('#l').append('<li>' + $('#c').val() + '</li>');\n{% endif %}`, `var id = {{ user.id }};\n$('#l').append('<li></li>');`],
    [`var u = location.hash.slice(1);\nwindow.location = u;`, `window.location = '/login?from=' + location.pathname;`],
  ]);
});

test('Pug may print counters and fields the validator already encoded', () => {
  const page = (template: string, chain = "body('title').trim().escape()") => count(rules({ 'views/a.pug': template, 'routes/a.js': `const { body } = require('express-validator');\nmodule.exports = [${chain}];` }), /RAW-HTML/);
  assert.equal(page('h1 !{book.title}'), 0);
  assert.equal(page('h1 !{book.title}', "body('title').trim(), body('isbn').escape()"), 1);
  assert.equal(page('p !{book_count}'), 0);
  assert.equal(page('li!= error.msg'), 0);
  assert.equal(page('li!= error.message'), 1);
});

test('raw output in template languages', () => {
  const one = (path: string) => (content: string) => count(rules({ [path]: content }), /RAW-HTML|EJS/);
  pairs(one('views/a.pug'), [[`p!= 'Hello, ' + name`, `p= 'Hello, ' + name`], [`script!= html`, `script!= JSON.stringify(data)`], [`p Hello !{name}`, `p Hello #{name}`]]);
  pairs(one('templates/a.html'), [
    [`<h2>{% raw query %}</h2>`, `<h2>{% raw xsrf_form_html() %}</h2>`],
    [`{% autoescape off %}\n{% block content %}{% endblock %}\n{% endautoescape %}`, `{% autoescape on %}\n{% block content %}{% endblock %}\n{% endautoescape %}`],
  ]);
  pairs(one('views/a.html'), [[`<a><%- marked(new String(todo.content)) %></a>`, `<a><%= new String(todo.content) %></a>`]]);
});

test('markup trusted by a framework escape hatch or a project component', () => {
  pairs((code) => count(rules({ 'src/client/a.controller.js': code }), /RAW-HTML/), [
    [`function f($sce, vm) { get().then((response) => { vm.r = $sce.trustAsHtml(response); }); }`, `function f($sce, vm) { vm.r = $sce.trustAsHtml('<b>ok</b>'); }`],
  ]);
  const component = `export const Inner = ({ html }) => { useEffect(() => { ref.current.innerHTML = html; }, [html]); return <div ref={ref} />; };`;
  const page = (use: string) => count(rules({ 'src/Inner.tsx': component, 'src/Page.tsx': `export const P = ({ item }) => ${use};` }), /RAW-HTML/);
  assert.equal(page('<Inner html={item.message} />'), 1);
  assert.equal(page('<Inner html="<b>ok</b>" />'), 0);
  assert.equal(page('<Inner html={DOMPurify.sanitize(item.message)} />'), 0);
  assert.equal(page('<Other html={item.message} />'), 0);
});

const py = async (code: string) => (await new PythonLanguageAdapter().analyze({
  files: [{ path: 'app.py', content: code, size: code.length }] as never, mode: 'fullstack',
})).detections.map((d) => `${d.cweId}`);
const flask = (route: string, body: string) => `from flask import Flask, request, jsonify, render_template_string, session\nimport html\napp = Flask(__name__)\n@app.route("${route}")\n${body}\n`;

test('python: a path parameter compiled inside a JSON answer is template injection', async () => {
  assert.ok((await py(flask('/s/<string:a>', 'def s(a):\n    return jsonify({"status": "up" + render_template_string(a)})'))).includes('CWE-1336'));
  assert.ok(!(await py(flask('/s/<string:a>', 'def s(a):\n    return jsonify({"status": "up" + render_template_string("ok")})'))).includes('CWE-1336'));
});

test('python: an escaping helper with a raw branch does not escape', async () => {
  const view = (branch: string) => flask('/p', `def p():\n    name = request.args.get("n")\n    def render(t):\n        return ${branch}\n    return f"<p>{render(name)}</p>"`);
  assert.ok((await py(view('t if app.debug else html.escape(t)'))).includes('CWE-79'));
  assert.ok(!(await py(view('html.escape(t)'))).includes('CWE-79'));
});

test('python: printing the whole flask session is sensitive', async () => {
  assert.ok((await py(flask('/p', 'def p():\n    print(session)\n    return "ok"'))).includes('CWE-532'));
  assert.ok(!(await py('session = make_db()\nprint(session)\n')).includes('CWE-532'));
});
