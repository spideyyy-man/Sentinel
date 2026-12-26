import test from 'node:test';
import assert from 'node:assert/strict';
import { runScanPipeline } from '../../server/engine/scanOrchestrator';

// Minimal shapes of false positives and misses found on real projects (docs/real-project-accuracy.md).
async function scan(files: Record<string, string>) {
  const ingested = Object.entries(files).map(([path, content]) => ({ path, content, size: Buffer.byteLength(content) }));
  const result = await runScanPipeline(
    { projectName: 'p', sourceType: 'folder', sourceLabel: 'p', files: ingested, totalFilesSeen: ingested.length, skippedFiles: 0, skippedReasons: [], totalBytes: 0 },
    'fullstack',
  );
  return result.findings;
}
const ids = async (files: Record<string, string>) => (await scan(files)).map((f) => f.ruleId ?? '');

test('library builds are not reported, the same code in app source is', async () => {
  const code = 'export function run(s) { return new Function(s); }\n';
  assert.ok((await ids({ 'src/a.js': code })).includes('BE-DYNAMIC-CODE-EXEC'));
  assert.ok(!(await ids({ 'static/lib.js': `/*! Lib v1.2.3 | MIT */\n${code}` })).includes('BE-DYNAMIC-CODE-EXEC'));
  assert.ok(!(await ids({ 'static/min.js': `var pad="${'x'.repeat(600)}";${code}` })).includes('BE-DYNAMIC-CODE-EXEC'));
});

test('CSRF is not reported for routes mounted by tests', async () => {
  const app = "const express = require('express');\nconst session = require('express-session');\nconst app = express();\napp.use(session({ secret: process.env.S }));\napp.post('/x', (req, res) => save(req.session.userId, req.body));\n";
  assert.ok((await ids({ 'server.js': app })).includes('BE-CSRF-MISSING'));
  assert.ok(!(await ids({ 'test/app.js': app })).includes('BE-CSRF-MISSING'));
});

test('require() of a computed path without request input is Low', async () => {
  const found = (await scan({ 'config/load.js': "const path = require('path');\nmodule.exports = require(path.resolve(__dirname, process.env.NODE_ENV));\n" }))
    .filter((f) => f.ruleId === 'BE-DYNAMIC-CODE-EXEC');
  assert.ok(found.every((f) => f.severity === 'Low'));
});

test('redirect with a literal same-origin prefix is not an open redirect', async () => {
  const route = (target: string) => ({ 'server.js': `const express = require('express');\nconst app = express();\napp.get('/go', (req, res) => res.redirect(${target}));\n` });
  assert.ok((await ids(route("'/' + req.query.to"))).includes('TAINT-OPEN-REDIRECT'));
  assert.ok(!(await ids(route("'/user/' + req.query.to"))).includes('TAINT-OPEN-REDIRECT'));
  const next = (origin: string) => ({ 'app/go/route.ts': `import { NextResponse } from 'next/server';\nexport async function GET(request: Request) {\n  const { searchParams } = new URL(request.url);\n  ${origin}\n  return NextResponse.redirect(\`\${origin}/boats?from=\${searchParams.get('from')}\`);\n}\n` });
  assert.ok((await ids(next("const origin = searchParams.get('origin');"))).includes('TAINT-OPEN-REDIRECT'));
  assert.ok(!(await ids(next('const { origin } = new URL(request.url);'))).includes('TAINT-OPEN-REDIRECT'));
});

test('$where built in a criteria helper is reported; numeric-only interpolation is not', async () => {
  const dao = (value: string) => ({
    'dao.js': `const { MongoClient } = require('mongodb');\nfunction find(col, raw) {\n  const n = parseInt(raw, 10);\n  const criteria = () => { return { $where: \`this.stocks > ${value}\` }; };\n  return col.find(criteria());\n}\n`,
  });
  assert.ok((await ids(dao("'${raw}'"))).includes('BE-NOSQL-INJECTION'));
  assert.ok(!(await ids(dao('${n}'))).includes('BE-NOSQL-INJECTION'));
});

test('libxmljs noent:true is XXE', async () => {
  const parse = (opts: string) => ({ 'x.js': `const libxmljs = require('libxmljs');\nmodule.exports = (body) => libxmljs.parseXmlString(body, ${opts});\n` });
  assert.ok((await ids(parse('{ noent: true }'))).includes('BE-XXE'));
  assert.ok(!(await ids(parse('{ noblanks: true }'))).includes('BE-XXE'));
});

test('aiohttp form data reaching a %-formatted query is SQL injection', async () => {
  const found = await ids({
    'app/__init__.py': '',
    'app/dao.py': "class Student:\n    @staticmethod\n    async def create(conn, name):\n        q = (\"INSERT INTO students (name) VALUES ('%(name)s')\" % {'name': name})\n        async with conn.cursor() as cur:\n            await cur.execute(q)\n",
    'app/views.py': "from aiohttp.web import Request\nfrom app.dao import Student\n\nasync def students(request: Request):\n    data = await request.post()\n    async with request.app['db'].acquire() as conn:\n        await Student.create(conn, data['name'])\n",
  });
  assert.ok(found.includes('PY-SQL-INJECTION'), found.join(','));
});

test('EJS unescaped output of a variable is reported; escaped, include, literal and layout body are not', async () => {
  const found = await ids({
    'views/a.ejs': "<p><%- user.bio %></p>\n<p><%- 'Hi ' + q %></p>\n",
  });
  assert.equal(found.filter((id) => id === 'FE-EJS-UNESCAPED').length, 2);
  const clean = await ids({
    'views/b.ejs': "<%= user.bio %>\n<%- include('nav', { user: user }) %>\n<%- include(partial) %>\n<%- body %>\n<%- '<br>' %>\n<%- JSON.stringify(data) %>\n<%- item.id %>\n<%- ok ? 'a' : 'b' %>\n",
  });
  assert.ok(!clean.includes('FE-EJS-UNESCAPED'));
});

test('Django |safe: model attributes, loop pairs and URL attributes are reported; framework values are not', async () => {
  const views = "from django.shortcuts import render\nfrom .models import Task\ndef page(request):\n    q = request.GET.get('q', '')\n    return render(request, 'app/page.html', {'q': q, 'task': Task.objects.get(pk=1)})\n";
  const lines = async (template: string) =>
    (await scan({ 'app/views.py': views, 'app/templates/app/page.html': template }))
      .filter((f) => f.ruleId === 'PY-TEMPLATE-XSS')
      .map((f) => f.primaryLine)
      .sort();
  assert.deepEqual(await lines('<h1>{{ task.title|safe }}</h1>\n<a href="/s?q={{ q|safe }}">again</a>\n'), [1, 2]);
  assert.deepEqual(
    await lines('<a href="/s?q={{ q }}">again</a>\n{{ form.name.help_text|safe }}\n{{ task.title }}\n{{ task.title|escape|safe }}\n{{ "<br>"|safe }}\n{% include "app/nav.html" %}\n'),
    [],
  );
});
