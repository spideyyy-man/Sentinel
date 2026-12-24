import assert from 'node:assert/strict';
import test from 'node:test';
import { PythonLanguageAdapter } from '../../server/engine/adapters/pythonLanguageAdapter';
import { runLayer2AstAnalysis } from '../../server/engine/layer2AstAnalyzer';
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

test('stored rows in hand-built pages need encoding, whichever way the row arrives', () => {
  const app = (body: string) => ({ 'server.js': `import Fastify from 'fastify';\nconst app = Fastify();\n${body}` });
  pairs((body) => count(rules(app(body)), /STORED-HTML/), [
    ["app.get('/', async (q, reply) => { const posts = await pool.query('select * from posts'); const items = posts.rows.map((p) => `<li>${p.title}</li>`).join(''); reply.type('text/html').send(layout(items)); });",
      "app.get('/', async (q, reply) => { const posts = await pool.query('select * from posts'); const items = posts.rows.map((p) => `<li>${esc(p.title)} ${p.id}</li>`).join(''); reply.type('text/html').send(layout(items)); });"],
    ["app.get('/n', (req, res) => { Note.findAll().then((notes) => { let out = ''; for (const { text } of notes) out += '<p>' + text + '</p>'; res.send(out); }); });",
      "app.get('/n', (req, res) => { Note.findAll().then((notes) => { res.json(notes.map((n) => n.text)); res.send('<p>ok</p>'); }); });"],
    ["function me(req) { return db.prepare('select * from users where id = ?').get(req.id); }\napp.get('/me', (req, res) => { const user = me(req); res.send(`<h1>${user.nickname}</h1>`); });",
      "function me(req) { return { nickname: 'demo' }; }\napp.get('/me', (req, res) => { const user = me(req); res.send(`<h1>${user.nickname}</h1>`); });"],
    ["db.all('select * from t', (err, rows) => { res.end(`<td>${rows[0].comment}</td>`); });", "db.all('select * from t', (err, rows) => { res.end(`<td>${rows[0].createdAt}</td>`); });"],
    ["const page = fs.readFileSync('page.html', 'utf8').replace(/{{(\\w+)}}/g, (m, name) => data[name]);", "const page = fs.readFileSync('page.html', 'utf8').replace(/{{(\\w+)}}/g, (m, name) => escapeHtml(data[name]));"],
  ]);
});

test('responses whose type or content is decided away from the send call', () => {
  pairs((body) => count(taint(body), /XSS/), [
    ["const body = `${req.query.cb}(${JSON.stringify(list)})`;\n  res.type('application/javascript').send(body);", "res.type('application/javascript').send(`handle(${JSON.stringify(req.query.cb)})`);"],
    ["const file = req.files.photo;\n  res.send(`<p>Saved ${file.name}</p>`);", "const file = req.files.photo;\n  res.send(`<p>Saved ${file.size}</p>`);"],
    ["res.send(req.body.title);", "res.send({ title: req.body.title });"],
    ["const page = ejs.render('<p>' + req.query.p + '</p>');\n  res.send(page);", "const page = ejs.render('<p><%= p %></p>', { p: req.query.p });\n  res.send(page);"],
    ["mailer.sendMail({ to: 'a@b.c', html: req.body.note });", "mailer.sendMail({ to: 'a@b.c', text: req.body.note });"],
  ]);
  const site = (type: string) => count(runLayer3SourceToSink(files({
    'src/types.js': `const common = { 'Content-Type': '${type}' };\nmodule.exports = { common };`,
    'src/app.js': `const express = require('express');\nconst url = require('url');\nconst { common } = require('./types');\nconst app = express();\napp.get('/x', (req, res) => { const q = url.parse(req.url, true).query; res.writeHead(404, common); res.end('no page ' + q.name); });`,
  }), 'fullstack').detections, /XSS/);
  assert.equal(site('text/html'), 1);
  assert.equal(site('text/plain'), 0);
});

test('HTML sinks fed only by the code itself, and thin DOM setters', () => {
  const dom = (code: string) => count(runLayer2AstAnalysis(files({ 'public/a.js': code }), 'fullstack').detections, /DOM-XSS/);
  pairs(dom, [
    ["let note = ''; if (x) note = '<b>done</b>'; else note = window.name; el.innerHTML = note;", "let note = ''; if (x) note = '<b>done</b>'; else note = '<i>no</i>'; el.innerHTML = note;"],
    ["function show(note) { note = '<b>x</b>' + note; el.innerHTML = note; }", "class View { setHtml(html) { this.node.innerHTML = html; } }"],
  ]);
  const setter = `class View { setHtml(html) { this.node.innerHTML = html; } }\n`;
  pairs((call) => count(rules({ 'public/a.js': setter + call }), /RAW-HTML/), [["view.setHtml('<b>' + user.name + '</b>');", "view.setHtml(template.render('row', user));"]]);
});

test('window messages: any sender, any receiver', () => {
  const both = (path: string) => (code: string) => count([...rules({ [path]: code }), ...(path.endsWith('.js') ? runLayer2AstAnalysis(files({ [path]: code }), 'fullstack').detections : [])], /POSTMESSAGE/);
  pairs(both('src/popup.js'), [
    ["function onNote(ev) { save(ev.data); }\nwindow.addEventListener('message', onNote);", "function onNote(ev) { if (ev.origin !== HOME) return; save(ev.data); }\nwindow.addEventListener('message', onNote);"],
    ["window.opener.postMessage({ accessToken }, '*');", "window.opener.postMessage({ accessToken }, HOME);"],
    ["window.addEventListener('message', (e) => save(e.data));", "socket.addEventListener('message', (e) => save(e.data));"],
    ["parent.postMessage(session.jwt, '*');", "parent.postMessage({ type: 'resize', height }, '*');"],
  ]);
  assert.equal(both('src/sw.js')("self.addEventListener('message', (event) => { if (event.data === 'go') self.skipWaiting(); });"), 0);
  pairs(both('src/Frame.svelte'), [
    ["<script lang=\"ts\">\n  const read = (ev: MessageEvent) => { value = ev.data; };\n  window.addEventListener('message', read);\n</script>", "<script lang=\"ts\">\n  const read = (ev: MessageEvent) => { if (ev.origin === home) value = ev.data; };\n  window.addEventListener('message', read);\n</script>"],
  ]);
});

test('JSON printed raw in a script block, traced to what the handler passes', () => {
  const page = (locals: string, tag = '<%- JSON.stringify(list) %>') => count(rules({
    'views/board.ejs': `<script>\nvar list = ${tag};\n</script>`, 'routes/a.js': `app.get('/', async (req, res) => { const rows = await Item.findAll(); res.render('board', { list: ${locals} }); });`,
  }), /RAW-HTML/);
  assert.equal(page('rows'), 1);
  assert.equal(page('req.query.list'), 1);
  assert.equal(page("['a', 'b']"), 0);
  assert.equal(page('rows', "<%- JSON.stringify(list).replace(/</g, '\\\\u003c') %>"), 0);
});

test('raw output in Handlebars, Marko and Pug helpers', () => {
  const one = (path: string) => (content: string) => count(rules({ [path]: content }), /RAW-HTML/);
  pairs(one('views/a.hbs'), [['<p>{{{comment.text}}}</p>', '<p>{{comment.text}}</p>{{{body}}}']]);
  pairs(one('views/a.marko'), [['<p>$!{input.text}</p>', '<p>${input.text}</p>']]);
  pairs(one('views/a.pug'), [['p!= marked(note)', 'p!= pager(pages, page)']]);
});

test('python: rows, callbacks and model text formatted into HTML', async () => {
  const xss = async (code: string) => (await py(code)).includes('CWE-79');
  const rowsPage = (cell: string) => flask('/l', `def l():\n    cur = db.cursor()\n    cur.execute("SELECT id, note FROM notes")\n    out = ""\n    for ident, note in cur.fetchall():\n        out += "<li>%s</li>" % ${cell}\n    return "<ul>" + out + "</ul>"`);
  assert.ok(await xss(rowsPage('note')));
  assert.ok(!await xss(rowsPage('html.escape(note)')));
  const jsonp = (check: string) => flask('/j', `def j():\n    callback = request.args.get("callback")\n${check}    return app.response_class(callback + "(" + json.dumps(items) + ")", mimetype="application/javascript")`);
  assert.ok(await xss(jsonp('')));
  assert.ok(!await xss(jsonp('    if not callback.isidentifier():\n        abort(400)\n')));
  const model = (body: string) => `from django.db import models\nfrom django.utils.safestring import mark_safe\nclass P(models.Model):\n    nick = models.CharField(max_length=9)\n    n = models.IntegerField()\n    def show(self):\n        return mark_safe(${body})\n`;
  assert.ok(await xss(model('self.nick')));
  assert.ok(!await xss(model('self.n')));
});

test('python: which responses are HTML', async () => {
  const xss = async (code: string) => (await py(code)).includes('CWE-79');
  assert.ok(await xss(flask('/w/<string:n>', 'def w(n):\n    return "Welcome " + n')));
  assert.ok(!await xss(flask('/w/<string:n>', 'def w(n):\n    return jsonify("Welcome " + n)')));
  const made = (type: string) => `from flask import Flask, request, make_response, Response\napp = Flask(__name__)\n@app.route("/m")\ndef m():\n    v = request.args.get("v")\n    return ${type}\n`;
  assert.ok(await xss(made('make_response("<b>" + v + "</b>")')));
  assert.ok(await xss(made('Response(v, mimetype="text/html")')));
  assert.ok(!await xss(made('Response("<b>" + v + "</b>", mimetype="text/plain")')));
  const fast = (cls: string) => `from fastapi import FastAPI\nfrom fastapi.responses import HTMLResponse\napp = FastAPI()\n@app.get("/g"${cls})\ndef g(name: str):\n    return f"<p>{name}</p>"\n`;
  assert.ok(await xss(fast(', response_class=HTMLResponse')));
  assert.ok(!await xss(fast('')));
  const mail = (field: string) => `from fastapi import FastAPI\nfrom fastapi.responses import HTMLResponse\napp = FastAPI()\nclass Mail:\n    def __init__(self, page, title):\n        self.page = page\n        self.title = title\n@app.get("/g")\ndef g(name: str):\n    m = Mail(page="<p>hi</p>", title=name)\n    return HTMLResponse(m.${field})\n`;
  assert.ok(await xss(mail('title')));
  assert.ok(!await xss(mail('page')));
});

test('python templates: stored loop columns, serialised data and filters after safe', async () => {
  const page = async (template: string, view = 'rows = db.execute("select 1").fetchall()\n    return render_template("a.html", rows=rows)') => {
    const sources = { 'app.py': flask('/t', `def t():\n    ${view}`).replace('jsonify,', 'jsonify, render_template,').replace('import html', 'import html, re'), 'templates/a.html': template };
    const found = await new PythonLanguageAdapter().analyze({ files: files(sources) as never, mode: 'fullstack' });
    return found.detections.filter((d) => d.cweId === 'CWE-79').length;
  };
  assert.equal(await page('{% for ident, text in rows %}<p>{{ text|safe }}</p>{% endfor %}'), 1);
  assert.equal(await page('{% for row in rows %}<p>{{ row[1]|safe }}</p>{% endfor %}'), 1);
  assert.equal(await page('{% for row in rows %}<p>{{ row[1] }}</p>{% endfor %}'), 0);
  assert.equal(await page('<script>var o = { d: {{ stats.hits|safe }} };</script>'), 0);
  assert.equal(await page('<script>var o = "{{ stats.hits|safe }}";</script>'), 1);
  assert.equal(await page('<p>{{ place.name|safe|slug_id }}</p>'), 0);
  assert.equal(await page('<p>{{ place.name|safe }}</p>'), 1);
  assert.equal(await page("{{ render_table(rows, safe_columns=['text']) }}"), 1);
  assert.equal(await page('{{ render_table(rows) }}'), 0);
  assert.equal(await page('<form action="{{ list.target|safe }}">'), 0);
  const query = (pattern: string) => `q = re.sub(${pattern}, "", request.args.get("q"))\n    return render_template("a.html", q=q)`;
  assert.ok(await page('<p>{{ q|safe }}</p>', query('r"</?script[^>]*>"')) > 0);
  assert.equal(await page('<p>{{ q|safe }}</p>', query('r"[^a-z]"')), 0);
});

test('what the server itself fixed or checked does not count as attacker controlled', () => {
  pairs((body) => count(taint(body), /XSS/), [
    ["res.type('application/javascript').send(`${req.query.done}(${list});`);", "const done = req.query.done;\n  if (typeof done !== 'string' || !/^\\w+$/.test(done)) { return res.status(400).end(); }\n  res.type('application/javascript').send(`${done}(${list});`);"],
    ["res.send('Total ' + eval(req.query.sum));", "res.send('Total ' + eval('1 + 1'));"],
  ]);
  pairs((body) => count(taint(body), /OPEN-REDIRECT/), [
    ["res.redirect(`${req.query.site}/home`);", "const to = `http://${proxyHost}:${proxyPort}/${req.query.page}`;\n  res.redirect(302, `${to}`);"],
  ]);
  pairs((body) => count(taint(body), /TEMPLATE-LOCALS/), [
    ["const form = req.body.form;\n  res.render('edit', form);", "const form = req.body.form;\n  res.render('edit', { form });"],
  ]);
  pairs((code) => count(rules({ 'src/m.js': code }), /POSTMESSAGE/), [
    ["function got(e) { save(e.data, location.origin); }\nwindow.addEventListener('message', got);", "function got(e) { if (e.origin === location.origin) save(e.data); }\nwindow.addEventListener('message', got);"],
  ]);
});

test('python: a comprehension variable belongs to its own list', async () => {
  const xss = async (code: string) => (await py(code)).includes('CWE-79');
  const page = (list: string) => flask('/h', `def h():\n    cur = db.cursor()\n    cur.execute("SELECT note FROM notes")\n    found = cur.fetchall()\n    heads = ["a", "b"]\n    size = len([a for a in found])\n    return "<table>" + "".join(["<th>{}</th>".format(a) for a in ${list}]) + "</table>"`);
  assert.ok(await xss(page('found')));
  assert.ok(!await xss(page('heads')));
});
